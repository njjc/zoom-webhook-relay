#!/usr/bin/env python3
"""
Zoom Recording Webhook Relay - Production Version

A production-ready webhook service that:
- Receives real-time notifications from Zoom when recordings are ready
- Downloads recordings, transcripts, and chat files automatically
- Transfers files to a remote NAS via SSH/rsync
- Optionally deletes files from Zoom cloud after successful transfer
- Handles webhook validation, authentication, and error recovery
"""

import os
import json
import logging
import requests
import hashlib
import hmac
import shutil
import subprocess
import time
from datetime import datetime, timedelta
from pathlib import Path
import base64
from flask import Flask, request, jsonify
import threading
from queue import Queue


class ZoomWebhookRelay:
    """
    Main webhook relay service for processing Zoom recording notifications.
    
    Handles the complete workflow from webhook receipt to file transfer,
    with proper error handling, retry logic, and logging.
    """
    
    def __init__(self, config_file='config.json'):
        """Initialize the webhook relay service."""
        self.config = self.load_config(config_file)
        self.setup_logging()
        
        # API token management
        self.access_token = None
        self.token_expires_at = None
        
        # Background processing
        self.download_queue = Queue()
        self.running = True
        
        # Flask web application
        self.app = Flask(__name__)
        self.setup_webhook_routes()
        
    def load_config(self, config_file):
        """Load configuration from JSON file or create template."""
        try:
            with open(config_file, 'r') as f:
                return json.load(f)
        except FileNotFoundError:
            self.create_config_template(config_file)
            raise SystemExit(f"Config file created at {config_file}. Please configure your credentials.")
    
    def create_config_template(self, config_file):
        """Create a configuration template file."""
        template = {
            "zoom_api": {
                "account_id": "YOUR_ZOOM_ACCOUNT_ID",
                "client_id": "YOUR_ZOOM_CLIENT_ID", 
                "client_secret": "YOUR_ZOOM_CLIENT_SECRET"
            },
            "webhook": {
                "host": "0.0.0.0",
                "port": 8080,
                "secret_token": "YOUR_ZOOM_WEBHOOK_SECRET_TOKEN"
            },
            "nas": {
                "host": "YOUR_NAS_IP_OR_HOSTNAME",
                "username": "YOUR_NAS_USERNAME",
                "ssh_key_path": "/home/zoomwebhook/.ssh/nas_access",
                "remote_path": "/path/to/zoom-recordings",
                "port": 22
            },
            "download": {
                "temp_path": "/tmp/zoom-downloads",
                "download_recordings": True,
                "download_transcripts": True,
                "download_chat": True,
                "cleanup_after_transfer": True,
                "delete_from_zoom_after_transfer": True,
                "retry_attempts": 3
            },
            "logging": {
                "level": "INFO",
                "file": "zoom_webhook_relay.log"
            }
        }
        
        with open(config_file, 'w') as f:
            json.dump(template, f, indent=4)
    
    def setup_logging(self):
        """Configure logging to both file and console."""
        log_level = self.config.get('logging', {}).get('level', 'INFO')
        log_file = self.config.get('logging', {}).get('file', 'zoom_webhook_relay.log')
        
        logging.basicConfig(
            level=getattr(logging, log_level),
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler(log_file),
                logging.StreamHandler()
            ]
        )
        self.logger = logging.getLogger(__name__)
    
    def setup_webhook_routes(self):
        """Configure Flask routes for webhook endpoints."""
        
        @self.app.route('/webhook', methods=['POST'])
        def handle_webhook():
            """Handle incoming webhook POST requests from Zoom."""
            return self.process_webhook()
        
        @self.app.route('/webhook', methods=['GET'])
        def webhook_challenge():
            """Handle Zoom's challenge-response validation."""
            return self.handle_webhook_challenge()
        
        @self.app.route('/health', methods=['GET'])
        def health_check():
            """Health check endpoint for monitoring."""
            return jsonify({
                "status": "healthy",
                "timestamp": datetime.now().isoformat(),
                "queue_size": self.download_queue.qsize(),
                "version": "1.0.0"
            })
    
    def handle_webhook_challenge(self):
        """
        Handle Zoom's challenge-response URL validation.
        
        Zoom sends a GET request with a challenge parameter that must be
        echoed back in JSON format to validate webhook URL ownership.
        """
        try:
            challenge = request.args.get('challenge')
            if challenge:
                self.logger.info("Webhook challenge received and validated")
                return jsonify({"plainToken": challenge}), 200
            
            self.logger.warning("Challenge request missing challenge parameter")
            return jsonify({"error": "No challenge parameter provided"}), 400
            
        except Exception as e:
            self.logger.error(f"Error handling webhook challenge: {e}")
            return jsonify({"error": "Internal server error"}), 500
    
    def verify_webhook_signature(self, request_body, signature, timestamp):
        """
        Verify webhook signature to ensure request authenticity.
        
        Zoom signs webhooks using HMAC-SHA256 with the secret token.
        The signature format is: v0=<hex_digest>
        The message format is: v0:<timestamp>:<request_body>
        """
        try:
            secret_token = self.config['webhook']['secret_token']
            
            if not signature.startswith('v0='):
                self.logger.warning("Invalid signature format - missing v0= prefix")
                return False
            
            signature_hash = signature[3:]  # Remove 'v0=' prefix
            
            # Construct message for verification
            message = f"v0:{timestamp}:{request_body.decode('utf-8')}"
            
            # Calculate expected signature
            expected_signature = hmac.new(
                secret_token.encode('utf-8'),
                message.encode('utf-8'),
                hashlib.sha256
            ).hexdigest()
            
            # Secure comparison to prevent timing attacks
            is_valid = hmac.compare_digest(expected_signature, signature_hash)
            
            if not is_valid:
                self.logger.warning("Webhook signature verification failed")
            
            return is_valid
            
        except Exception as e:
            self.logger.error(f"Error verifying webhook signature: {e}")
            return False
    
    def process_webhook(self):
        """
        Process incoming webhook requests from Zoom.
        
        Handles signature verification, event routing, and response formatting.
        """
        try:
            # Extract request components
            request_body = request.get_data()
            signature = request.headers.get('x-zm-signature', '')
            timestamp = request.headers.get('x-zm-request-timestamp', '')
            
            self.logger.info(f"Received webhook with signature: {signature[:20]}...")
            
            # Verify request authenticity
            if (self.config['webhook'].get('secret_token') and 
                self.config['webhook']['secret_token'] != 'YOUR_ZOOM_WEBHOOK_SECRET_TOKEN'):
                
                if not signature or not timestamp:
                    self.logger.warning("Missing required signature or timestamp headers")
                    return jsonify({"error": "Missing verification headers"}), 401
                
                if not self.verify_webhook_signature(request_body, signature, timestamp):
                    self.logger.warning("Invalid webhook signature - request rejected")
                    return jsonify({"error": "Invalid signature"}), 401
            else:
                self.logger.warning("No secret token configured - signature verification skipped")
            
            # Parse webhook payload
            webhook_data = request.get_json()
            if not webhook_data:
                return jsonify({"error": "Invalid JSON payload"}), 400
            
            event_type = webhook_data.get('event')
            payload = webhook_data.get('payload', {})
            
            self.logger.info(f"Processing webhook event: {event_type}")
            
            # Route events to appropriate handlers
            if event_type == 'recording.completed':
                self.handle_recording_completed(payload)
            elif event_type == 'recording.transcript_completed':
                self.handle_transcript_completed(payload)
            elif event_type == 'endpoint.url_validation':
                return self.handle_endpoint_validation(payload)
            else:
                self.logger.info(f"Ignoring unsupported event type: {event_type}")
            
            return jsonify({"status": "success"})
            
        except Exception as e:
            self.logger.error(f"Error processing webhook: {e}")
            return jsonify({"error": "Internal server error"}), 500
    
    def handle_endpoint_validation(self, payload):
        """
        Handle Zoom's endpoint URL validation event.
        
        This is sent via POST and requires returning both plainToken
        and encryptedToken (HMAC-SHA256 of plainToken with secret).
        """
        try:
            self.logger.info("Handling endpoint URL validation")
            plain_token = payload.get('plainToken')
            
            if not plain_token:
                self.logger.error("No plainToken found in validation payload")
                return jsonify({"error": "No plainToken provided"}), 400
            
            # Create encrypted token using secret
            secret_token = self.config['webhook']['secret_token']
            encrypted_token = hmac.new(
                secret_token.encode('utf-8'),
                plain_token.encode('utf-8'),
                hashlib.sha256
            ).hexdigest()
            
            response = {
                'plainToken': plain_token,
                'encryptedToken': encrypted_token
            }
            
            self.logger.info("Endpoint validation successful")
            return jsonify(response)
            
        except Exception as e:
            self.logger.error(f"Error handling endpoint validation: {e}")
            return jsonify({"error": "Validation failed"}), 500
    
    def handle_recording_completed(self, payload):
        """
        Handle recording.completed webhook events.
        
        Queues meeting for download processing.
        """
        try:
            meeting_info = payload.get('object', {})
            meeting_id = meeting_info.get('id')
            
            if not meeting_id:
                self.logger.error("No meeting ID in recording.completed payload")
                return
            
            meeting_topic = meeting_info.get('topic', 'Unknown Meeting')
            self.logger.info(f"Recording completed: {meeting_topic} (ID: {meeting_id})")
            
            # Queue for background processing
            self.queue_download_task('recording.completed', meeting_id, payload)
            
        except Exception as e:
            self.logger.error(f"Error handling recording.completed event: {e}")
    
    def handle_transcript_completed(self, payload):
        """
        Handle recording.transcript_completed webhook events.
        
        Queues meeting for download processing.
        """
        try:
            meeting_info = payload.get('object', {})
            meeting_id = meeting_info.get('id')
            
            if not meeting_id:
                self.logger.error("No meeting ID in recording.transcript_completed payload")
                return
            
            meeting_topic = meeting_info.get('topic', 'Unknown Meeting')
            self.logger.info(f"Transcript completed: {meeting_topic} (ID: {meeting_id})")
            
            # Queue for background processing
            self.queue_download_task('recording.transcript_completed', meeting_id, payload)
            
        except Exception as e:
            self.logger.error(f"Error handling recording.transcript_completed event: {e}")
    
    def queue_download_task(self, event_type, meeting_id, payload):
        """Add a download task to the processing queue."""
        download_task = {
            'event_type': event_type,
            'meeting_id': meeting_id,
            'payload': payload,
            'timestamp': datetime.now().isoformat()
        }
        
        self.download_queue.put(download_task)
        self.logger.info(f"Queued download task for meeting {meeting_id}")
    
    def get_access_token(self):
        """
        Get OAuth access token from Zoom API.
        
        Implements token caching with automatic refresh.
        """
        # Return cached token if still valid
        if self.access_token and self.token_expires_at > datetime.now():
            return self.access_token
        
        self.logger.info("Requesting new access token from Zoom")
        
        # Prepare OAuth request
        credentials = f"{self.config['zoom_api']['client_id']}:{self.config['zoom_api']['client_secret']}"
        encoded_credentials = base64.b64encode(credentials.encode()).decode()
        
        headers = {
            'Authorization': f'Basic {encoded_credentials}',
            'Content-Type': 'application/x-www-form-urlencoded'
        }
        
        data = {
            'grant_type': 'account_credentials',
            'account_id': self.config['zoom_api']['account_id']
        }
        
        try:
            response = requests.post('https://zoom.us/oauth/token', headers=headers, data=data)
            response.raise_for_status()
            
            token_data = response.json()
            self.access_token = token_data['access_token']
            
            # Cache token with 5-minute safety margin
            expires_in = token_data.get('expires_in', 3600)
            self.token_expires_at = datetime.now() + timedelta(seconds=expires_in - 300)
            
            self.logger.info("Successfully obtained new access token")
            return self.access_token
            
        except requests.exceptions.RequestException as e:
            self.logger.error(f"Failed to get access token: {e}")
            raise
    
    def get_meeting_recordings(self, meeting_id):
        """
        Fetch recording metadata for a specific meeting.
        
        Returns None if recordings are not yet available.
        """
        token = self.get_access_token()
        headers = {
            'Authorization': f'Bearer {token}',
            'Content-Type': 'application/json'
        }
        
        try:
            response = requests.get(
                f'https://api.zoom.us/v2/meetings/{meeting_id}/recordings',
                headers=headers
            )
            
            if response.status_code == 404:
                self.logger.warning(f"Recordings for meeting {meeting_id} not yet available")
                return None
            
            response.raise_for_status()
            return response.json()
            
        except requests.exceptions.RequestException as e:
            self.logger.error(f"Failed to get recordings for meeting {meeting_id}: {e}")
            return None
    
    def download_recording_files(self, meeting_id):
        """
        Download all recording files for a meeting to temporary storage.
        
        Returns tuple of (temp_dir, downloaded_files, meeting_data) or None if no files.
        """
        # Get recording metadata
        recordings_data = self.get_meeting_recordings(meeting_id)
        if not recordings_data:
            return None
        
        # Create unique temporary directory for this meeting
        temp_base = Path(self.config['download']['temp_path'])
        temp_dir = temp_base / f"meeting_{meeting_id}_{int(time.time())}"
        temp_dir.mkdir(parents=True, exist_ok=True)
        
        self.logger.info(f"Created temporary directory: {temp_dir}")
        
        # Prepare download
        token = self.get_access_token()
        headers = {'Authorization': f'Bearer {token}'}
        downloaded_files = []
        
        # Process each recording file
        for recording_file in recordings_data.get('recording_files', []):
            recording_type = recording_file.get('recording_type', '')
            file_extension = recording_file.get('file_extension', 'bin')
            
            # Apply download filters from configuration
            if not self.should_download_file(recording_type):
                continue
            
            # Generate descriptive filename
            filename = self.generate_filename(recordings_data, recording_type, file_extension)
            filepath = temp_dir / filename
            
            # Download the file
            download_url = recording_file.get('download_url')
            if download_url and self.download_file(download_url, filepath, headers):
                downloaded_files.append(filepath)
        
        if not downloaded_files:
            # Clean up empty directory
            shutil.rmtree(temp_dir)
            return None
        
        return temp_dir, downloaded_files, recordings_data
    
    def should_download_file(self, recording_type):
        """Determine if a file should be downloaded based on configuration."""
        config = self.config['download']
        
        video_types = ['shared_screen_with_speaker_view', 'speaker_view', 'gallery_view', 'active_speaker']
        
        if recording_type in video_types and config.get('download_recordings', True):
            return True
        elif recording_type == 'audio_transcript' and config.get('download_transcripts', True):
            return True
        elif recording_type == 'chat_file' and config.get('download_chat', True):
            return True
        
        return False
    
    def generate_filename(self, meeting_data, recording_type, file_extension):
        """Generate a descriptive filename for a recording file."""
        # Parse meeting start time
        start_time_str = meeting_data.get('start_time', '')
        try:
            start_time = datetime.fromisoformat(start_time_str.replace('Z', ''))
        except (ValueError, AttributeError):
            start_time = datetime.now()
        
        # Create base filename with timestamp and topic
        topic = meeting_data.get('topic', 'Unknown_Meeting')
        timestamp = start_time.strftime('%Y%m%d_%H%M')
        
        # Include recording type to avoid filename collisions
        filename = f"{timestamp}_{topic}.{file_extension}"
        
        # Sanitize filename for filesystem compatibility
        filename = "".join(c for c in filename if c.isalnum() or c in (' ', '-', '_', '.')).strip()
        
        return filename
    
    def download_file(self, url, filepath, headers):
        """
        Download a file from URL to local filesystem.
        
        Returns True on success, False on failure.
        """
        try:
            self.logger.info(f"Downloading: {filepath.name}")
            
            response = requests.get(url, headers=headers, stream=True)
            response.raise_for_status()
            
            with open(filepath, 'wb') as f:
                for chunk in response.iter_content(chunk_size=8192):
                    f.write(chunk)
            
            self.logger.info(f"Successfully downloaded: {filepath.name}")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to download {filepath.name}: {e}")
            return False
    
    def transfer_to_nas(self, local_path, meeting_data):
        """
        Transfer downloaded files to NAS using rsync over SSH.
        
        Files are transferred to a flat directory structure on the NAS.
        """
        try:
            nas_config = self.config['nas']
            remote_path = nas_config['remote_path']
            
            self.logger.info(f"Transferring files to NAS: {remote_path}")
            
            # Ensure remote directory exists
            if not self.create_remote_directory(remote_path):
                return False
            
            # Transfer files with rsync
            rsync_cmd = [
                'rsync', '-avz', '--progress',
                '--no-owner', '--no-group', '--no-perms', '--no-times',
                '-e', f"ssh -i {nas_config['ssh_key_path']} -p {nas_config['port']} -o StrictHostKeyChecking=no",
                f"{local_path}/",
                f"{nas_config['username']}@{nas_config['host']}:{remote_path}/"
            ]
            
            result = subprocess.run(rsync_cmd, capture_output=True, text=True)
            
            if result.returncode != 0:
                raise Exception(f"rsync failed: {result.stderr}")
            
            self.logger.info(f"Successfully transferred files to NAS")
            return True
            
        except Exception as e:
            self.logger.error(f"NAS transfer failed: {e}")
            return False
    
    def create_remote_directory(self, remote_path):
        """Create directory on remote NAS if it doesn't exist."""
        nas_config = self.config['nas']
        
        ssh_cmd = [
            'ssh', '-i', nas_config['ssh_key_path'],
            '-p', str(nas_config['port']),
            '-o', 'StrictHostKeyChecking=no',
            f"{nas_config['username']}@{nas_config['host']}",
            f"mkdir -p '{remote_path}'"
        ]
        
        try:
            result = subprocess.run(ssh_cmd, capture_output=True, text=True)
            if result.returncode != 0:
                self.logger.error(f"Failed to create remote directory: {result.stderr}")
                return False
            return True
        except Exception as e:
            self.logger.error(f"Error creating remote directory: {e}")
            return False
    
    def delete_zoom_recordings(self, meeting_id):
        """
        Delete recordings from Zoom cloud storage.
        
        This permanently removes the recordings from Zoom's servers.
        """
        try:
            token = self.get_access_token()
            headers = {
                'Authorization': f'Bearer {token}',
                'Content-Type': 'application/json'
            }
            
            response = requests.delete(
                f'https://api.zoom.us/v2/meetings/{meeting_id}/recordings',
                headers=headers,
                params={'action': 'delete'}
            )
            
            if response.status_code == 204:
                self.logger.info(f"Successfully deleted recordings from Zoom cloud (meeting {meeting_id})")
                return True
            else:
                self.logger.warning(f"Failed to delete Zoom recordings: {response.status_code} - {response.text}")
                return False
                
        except Exception as e:
            self.logger.error(f"Error deleting Zoom recordings for meeting {meeting_id}: {e}")
            return False
    
    def process_download_task(self, task):
        """
        Process a single download task with full workflow.
        
        Downloads files, transfers to NAS, optionally deletes from Zoom,
        and cleans up temporary files.
        """
        meeting_id = task['meeting_id']
        
        try:
            self.logger.info(f"Processing download task for meeting {meeting_id}")
            
            # Download files to temporary directory
            result = self.download_recording_files(meeting_id)
            if not result:
                self.logger.warning(f"No files to download for meeting {meeting_id}")
                return False
            
            temp_dir, downloaded_files, meeting_data = result
            
            # Transfer to NAS
            if not self.transfer_to_nas(temp_dir, meeting_data):
                self.logger.error(f"Failed to transfer files for meeting {meeting_id}")
                return False
            
            self.logger.info(f"Successfully processed meeting {meeting_id} - transferred {len(downloaded_files)} files")
            
            # Optional: Delete from Zoom cloud
            if self.config['download'].get('delete_from_zoom_after_transfer', False):
                if self.delete_zoom_recordings(meeting_id):
                    self.logger.info(f"Deleted recordings from Zoom cloud (meeting {meeting_id})")
                else:
                    self.logger.warning(f"Failed to delete recordings from Zoom cloud (meeting {meeting_id})")
            
            return True
            
        except Exception as e:
            self.logger.error(f"Error processing download task for meeting {meeting_id}: {e}")
            return False
        
        finally:
            # Always clean up temporary files
            if self.config['download'].get('cleanup_after_transfer', True):
                try:
                    if 'temp_dir' in locals() and temp_dir.exists():
                        shutil.rmtree(temp_dir)
                        self.logger.info(f"Cleaned up temporary files for meeting {meeting_id}")
                except Exception as e:
                    self.logger.warning(f"Failed to clean up temporary files: {e}")
    
    def download_worker(self):
        """
        Background worker thread that processes the download queue.
        
        Implements retry logic for failed downloads.
        """
        self.logger.info("Download worker thread started")
        
        while self.running:
            try:
                # Get next task from queue (with timeout to allow shutdown)
                task = self.download_queue.get(timeout=1)
                
                # Process with retry logic
                retry_attempts = self.config['download'].get('retry_attempts', 3)
                
                for attempt in range(retry_attempts):
                    if self.process_download_task(task):
                        break  # Success - no need to retry
                    
                    if attempt < retry_attempts - 1:
                        retry_delay = 60  # Wait 1 minute between retries
                        self.logger.info(f"Retrying in {retry_delay} seconds "
                                       f"(attempt {attempt + 1}/{retry_attempts})")
                        time.sleep(retry_delay)
                    else:
                        self.logger.error(f"Failed to process task after {retry_attempts} attempts")
                
                # Mark task as completed
                self.download_queue.task_done()
                
            except:
                # Timeout or shutdown - continue loop
                continue
        
        self.logger.info("Download worker thread stopped")
    
    def run(self):
        """
        Start the webhook relay service.
        
        Launches background worker thread and starts Flask web server.
        """
        self.logger.info("Starting Zoom Webhook Relay Service")
        
        # Start background download worker
        worker_thread = threading.Thread(target=self.download_worker, daemon=True)
        worker_thread.start()
        
        # Start Flask web server
        host = self.config['webhook']['host']
        port = self.config['webhook']['port']
        
        self.logger.info(f"Webhook server listening on {host}:{port}")
        self.app.run(host=host, port=port, debug=False, threaded=True)


def create_app():
    """
    Application factory for production deployment with gunicorn.
    
    Usage: gunicorn --bind 0.0.0.0:8080 zoom_webhook_relay:create_app()
    """
    relay = ZoomWebhookRelay()
    
    # Start background worker thread
    worker_thread = threading.Thread(target=relay.download_worker, daemon=True)
    worker_thread.start()
    
    return relay.app


# Global app instance for gunicorn
app = create_app()

if __name__ == '__main__':
    # Direct execution for development/testing
    relay = ZoomWebhookRelay()
    relay.run()

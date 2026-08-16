import time
from collections import defaultdict
from threading import Lock
import logging
from typing import Dict, Tuple

logger = logging.getLogger(__name__)

class RateLimiter:
    def __init__(self):
        self._requests = defaultdict(list)
        self._lock = Lock()
        
    def _cleanup_old_requests(self, key: str, window: int):
        """Remove requests older than the window"""
        current_time = time.time()
        with self._lock:
            self._requests[key] = [
                req_time for req_time in self._requests[key]
                if current_time - req_time < window
            ]

    def check_rate_limit(
        self, 
        key: str, 
        max_requests: int = 100, 
        window: int = 60
    ) -> Tuple[bool, Dict]:
        """
        Check if the request should be rate limited
        
        Args:
            key: Identifier for the client (IP, API key, etc.)
            max_requests: Maximum number of requests allowed in the window
            window: Time window in seconds
            
        Returns:
            Tuple of (is_allowed, limit_info)
        """
        current_time = time.time()
        
        # Clean up old requests
        self._cleanup_old_requests(key, window)
        
        with self._lock:
            # Count recent requests
            recent_requests = len(self._requests[key])
            
            # Check if limit exceeded
            if recent_requests >= max_requests:
                logger.warning(f"Rate limit exceeded for {key}")
                oldest_request = min(self._requests[key]) if self._requests[key] else current_time
                reset_time = oldest_request + window
                return False, {
                    "limit": max_requests,
                    "remaining": 0,
                    "reset": reset_time,
                    "retry_after": max(0, reset_time - current_time)
                }
            
            # Add new request
            self._requests[key].append(current_time)
            
            # Calculate reset time based on oldest request in window
            reset_time = current_time + window
            if self._requests[key]:
                oldest_request = min(self._requests[key])
                if oldest_request + window > current_time:
                    reset_time = oldest_request + window
            
            return True, {
                "limit": max_requests,
                "remaining": max_requests - recent_requests - 1,
                "reset": reset_time,
                "retry_after": None
            }

    def get_current_usage(self, key: str, window: int = 60) -> Dict:
        """Get current rate limit usage for a key"""
        self._cleanup_old_requests(key, window)
        
        with self._lock:
            recent_requests = len(self._requests[key])
            oldest_request = min(self._requests[key]) if self._requests[key] else time.time()
            
            return {
                "total_requests": recent_requests,
                "window_start": oldest_request,
                "window_end": time.time(),
                "request_times": sorted(self._requests[key])
            }

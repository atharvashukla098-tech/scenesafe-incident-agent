"""ThreadingHTTPServer that treats client disconnects/timeouts as normal and logs only real errors."""
import socket
import sys
from http.server import ThreadingHTTPServer


class QuietServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionError, TimeoutError, socket.timeout, BrokenPipeError)):
            return
        super().handle_error(request, client_address)

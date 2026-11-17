from django.core.files.uploadhandler import FileUploadHandler, StopUpload

from .archive import Limits


class BoundedUploadHandler(FileUploadHandler):
    """Abort streaming before Django spools an oversized file to disk."""

    def __init__(self, request=None):
        super().__init__(request)
        self.total = 0

    def receive_data_chunk(self, raw_data, start):
        self.total += len(raw_data)
        if self.total > Limits().compressed:
            self.request.appsec_upload_exceeded = True
            raise StopUpload(connection_reset=True)
        return raw_data

    def file_complete(self, file_size):
        return None

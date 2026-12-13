from typing import Optional
import mimetypes
import os

import magic

# MIME Type - Archived Extensions
compressed_extensions = {
    # 7-Zip
    'application/x-7z-compressed': '.7z',
    
    # RAR
    'application/x-rar': '.rar',
    'application/x-rar-compressed': '.rar',
    
    # TAR and its variants
    'application/x-tar': '.tar',
    'application/x-gtar': '.tar',
    
    # Gzip
    'application/gzip': '.gz',
    'application/x-gzip': '.gz',
    
    # Bzip2
    'application/x-bzip2': '.bz2',
    
    # XZ / LZMA
    'application/x-xz': '.xz',
    'application/x-lzma': '.lzma',
    
    # Zstandard
    'application/zstd': '.zst',
    'application/x-zstd': '.zst',
    
    # Compress (.Z)
    'application/x-compress': '.Z',
    
    # CAB (Windows Cabinet)
    'application/vnd.ms-cab-compressed': '.cab',
    
    # ARJ
    'application/x-arj': '.arj',
    
    # Apple Disk Image
    'application/x-apple-diskimage': '.dmg',
    
    # Debian Package
    'application/vnd.debian.binary-package': '.deb',
    
    # Red Hat Package
    'application/x-rpm': '.rpm',
    
    # LZH
    'application/x-lzh-compressed': '.lzh',
    
    # CPIO
    'application/x-cpio': '.cpio',
    
    # LZ4
    'application/x-lz4': '.lz4',
    
    # Brotli (mostly used in web content)
    'application/x-brotli': '.br',
    'application/brotli': '.br',
    
    # Zip and variants
    'application/zip': '.zip',
    'application/x-zip-compressed': '.zip'
}

# Keywords - Office Extensions
zipped_office_keywords_extensions = {
    'Microsoft Word 2007+': '.docx',
    'Microsoft PowerPoint 2007+': '.pptx',
    'Microsoft Excel 2007+': '.xlsx',
    'OpenDocument Text': '.odt',
    'OpenDocument Presentation': '.odp',
    'OpenDocument Spreadsheet': '.ods',
}

# All Office Extensions
office_extensions = ['.doc', '.docx', '.ppt', '.pptx', '.xls', '.xlsx', '.odt', '.ods', '.odp']

# PE - MIME Types
pe_mime_types = ['application/x-dosexec', 'application/vnd.microsoft.portable-executable']

# PE - Extensions
pe_extensions = ['.exe', '.dll']

# Source code extensions grouped under generic text/x-c MIME type
c_family_extensions = {'.c', '.cpp', '.cc', '.cxx', '.h', '.hpp'}

# MIME Type - Generic Extensions
fallback_generic_extensions = {
    'application/x-dosexec': '.exe',
    'application/vnd.microsoft.portable-executable': '.exe',
    'application/x-msdownload': '.exe',
    'application/x-sharedlib': '.dll',
    "image/vnd.adobe.photoshop": '.psd'
}

class File:
    """Base file wrapper providing magic-byte MIME identification and extension checks."""

    file_path: str
    mime_type: str
    description: str

    declared_extension: str
    actual_extension: Optional[str]

    def __init__(self, file_path: str):
        self.file_path = file_path
        self.mime_type = magic.from_file(file_path, mime=True)
        self.description = magic.from_file(file_path)
        self.declared_extension = os.path.splitext(file_path)[1]
        self.actual_extension = self.get_actual_extension()

    def get_actual_extension(self) -> Optional[str]:
        declared_lower = self.declared_extension.lower()

        # Handle (WIM) Windows Imaging Format specially
        if (
            self.mime_type == "application/octet-stream"
            and declared_lower == ".wim"
            and ("WIM" in self.description.upper())
        ):
            return ".wim"

        # Generic octet-stream means unknown binary data; avoid guessing ".bin" as a mismatch
        if self.mime_type == "application/octet-stream":
            return None

        # Encrypted Office documents (CDFV2 Encrypted) appear as application/encrypted
        if self.mime_type == "application/encrypted" and declared_lower in office_extensions:
            return declared_lower

        # libmagic reports C and C++ headers/sources under text/x-c
        if self.mime_type in ("text/x-c", "text/x-c++") and declared_lower in c_family_extensions:
            return declared_lower

        # Some OOXML / OpenDocument files are reported as application/zip by libmagic
        if self.mime_type == "application/zip":
            for keyword, ext in zipped_office_keywords_extensions.items():
                if keyword in self.description:
                    return ext

            if declared_lower in zipped_office_keywords_extensions.values():
                return declared_lower

        # Guess all types in the mimetypes database
        mt_all_guessed_extensions = mimetypes.guess_all_extensions(self.mime_type)

        if mt_all_guessed_extensions:
            if declared_lower in mt_all_guessed_extensions:
                return declared_lower
            return mt_all_guessed_extensions[0]

        if self.mime_type in compressed_extensions:
            return compressed_extensions[self.mime_type]

        if self.mime_type in fallback_generic_extensions:
            return fallback_generic_extensions[self.mime_type]

        # Last-ditch check: see if a non-empty declared extension appears in MIME or description
        if declared_lower and (
            declared_lower[1:] in self.mime_type.lower()
            or declared_lower in self.description.lower()
        ):
            return declared_lower

        return None

    def is_compressed(self) -> bool:
        if self.actual_extension and self.actual_extension.lower() in office_extensions:
            return False
        return self.mime_type in compressed_extensions

    def has_extension_mismatch(self) -> bool:
        if not self.declared_extension or not self.actual_extension:
            return False
        return self.declared_extension.lower() != self.actual_extension.lower()

    def __str__(self) -> str:
        return (
            f"File: {self.file_path}, MIME Type: {self.mime_type}, "
            f"Description: {self.description}, Declared Extension: {self.declared_extension}, "
            f"Actual Extension: {self.actual_extension}, Compressed: {self.is_compressed()}"
        )
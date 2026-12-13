from typing import Optional
import zipfile

import py7zr
import rarfile

from file import File

# Archive Extensions that feature Password Protection
archive_password_supported = ['.zip', '.rar', '.7z']


class CompressedFile(File):
    """Static analyzer for compressed archives (.zip, .7z, .rar)."""

    def __init__(self, file_path: str):
        super().__init__(file_path)

    def is_password_protected(self) -> Optional[bool]:
        if self.actual_extension not in archive_password_supported:
            return False

        if self.actual_extension == ".zip":
            return is_zip_password_protected(self.file_path)
        if self.actual_extension == ".7z":
            return is_7z_password_protected(self.file_path)
        if self.actual_extension == ".rar":
            return is_rar_password_protected(self.file_path)
        return False
        

def is_zip_password_protected(file_path):
    try:
        with zipfile.ZipFile(file_path) as zf:
            for zinfo in zf.infolist():
                if zinfo.flag_bits & 0x1:
                    return True
            return False
    except Exception:
        return False

def is_7z_password_protected(file_path):

    try:
        with py7zr.SevenZipFile(file_path, mode='r') as archive:
            file_info_list = list(archive.list())
            
            # If the file list is empty, we might be dealing with an unusual or corrupt archive.
            if not file_info_list:
                return None
            
            # First, check the encrypted flag for each file entry.
            for file_info in file_info_list:
                # If any file info indicates encryption, then its contents require a password.
                if getattr(file_info, 'encrypted', False):
                    return True
            
            # Even if none of the file info entries are flagged as encrypted,
            # try reading one non-directory file to test extraction.
            for file_info in file_info_list:
                if not getattr(file_info, 'is_directory', False):
                    try:
                        # The read() method returns a dict mapping filenames to byte streams.
                        # We only attempt to read one file.
                        archive.read([file_info.filename])
                    except py7zr.exceptions.PasswordRequired:
                        return True  # Cannot extract the file without a password.
                    except Exception as e:
                        # In case of other exceptions (e.g. extraction error), log and return None.
                        print(f"Error during extraction attempt: {e}")
                        return None
                    break  # Successfully read one file, so assume no password is required.
            
            return False  # No evidence of encryption was found.
    
    except py7zr.exceptions.PasswordRequired:
        # The archive cannot even be opened without a password.
        return True
    except Exception as e:
        print(f"Error processing archive: {e}")
        return None

def is_rar_password_protected(file_path):
    try:
        with rarfile.RarFile(file_path) as rf:
            rf.testrar()
            return False
    except rarfile.PasswordRequired:
        return True
    except Exception:
        return False
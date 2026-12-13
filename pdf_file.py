import ipaddress
import re
from typing import Dict, List

import tldextract
from PyPDF2 import PdfReader

from file import File

_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())


class PDFFile(File):
    """Static analyzer for PDF documents (encryption, text extraction, IOCs)."""

    text: str

    def __init__(self, file_path: str):
        super().__init__(file_path)
        self.text = ""

        if not self.is_password_protected():
            self.text = self.extract_text()

    def is_password_protected(self) -> bool:
        return is_pdf_password_protected(self.file_path)

    def extract_text(self) -> str:
        try:
            reader = PdfReader(self.file_path)
            return "".join(page.extract_text() or "" for page in reader.pages)
        except Exception as e:
            print(f"Error reading PDF: {e}")
            return ""

    def find_urls_ips_domains(self) -> Dict[str, List[str]]:
        urls = re.findall(r'https?://[^\s)>\]]+', self.text)

        ips = []
        for candidate in re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', self.text):
            try:
                ipaddress.ip_address(candidate)
                ips.append(candidate)
            except ValueError:
                pass

        domains = []
        for candidate in re.findall(r'\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b', self.text):
            ext = _TLD_EXTRACTOR(candidate)
            if ext.domain and ext.suffix:
                domains.append(candidate)

        return {
            "urls": sorted(set(urls)),
            "ip_addresses": sorted(set(ips)),
            "domain_names": sorted(set(domains)),
        }


def is_pdf_password_protected(file_path: str) -> bool:
    try:
        reader = PdfReader(file_path)
        return reader.is_encrypted
    except Exception as e:
        print(f"Error checking encryption: {e}")
        return False

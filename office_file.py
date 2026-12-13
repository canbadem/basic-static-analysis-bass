import html
import os
import tempfile
import zipfile
from typing import Dict, Optional
from xml.etree import ElementTree as ET

import msoffcrypto
import olefile
from docx import Document
from oletools.olevba import VBA_Parser

from file import File

class OfficeFile(File):
    """Static analyzer for legacy OLE, OOXML, and OpenDocument Office files."""

    language_code: str
    page_count: int
    encrypted: bool
    has_macros: bool
    password_protected: bool

    def __init__(self, file_path: str):
        super().__init__(file_path)
        self.encrypted = self.is_encrypted()
        self.language_code = self.get_language_code()
        self.has_macros = self.check_macros()
        self.password_protected = self.encrypted
        self.page_count = self.get_page_count()

    def get_extension(self) -> Optional[str]:
        return self.actual_extension

    def is_encrypted(self) -> bool:
        try:
            ext = self.get_extension()

            # Check with msoffcrypto first (covers both CDFV2-encrypted OOXML and legacy OLE)
            try:
                with open(self.file_path, 'rb') as f:
                    office_file = msoffcrypto.OfficeFile(f)
                    if office_file.is_encrypted():
                        return True
            except Exception:
                pass

            # For XML/ZIP-based Office formats (OOXML and OpenDocument)
            if ext in ['.docx', '.xlsx', '.pptx', '.odp', '.odt', '.ods']:
                try:
                    with zipfile.ZipFile(self.file_path) as zf:
                        for item in zf.namelist():
                            if 'encryptioninfo' in item.lower() or 'encryptedpackage' in item.lower():
                                return True
                    return False
                except zipfile.BadZipFile:
                    return True

            # For legacy OLE Office formats
            elif ext in ['.doc', '.xls', '.ppt']:
                try:
                    with olefile.OleFileIO(self.file_path) as ole:
                        if ole.exists('EncryptedSummary') or ole.exists('EncryptionInfo'):
                            return True
                        if ext == '.doc' and ole.exists('WordDocument'):
                            header = ole.openstream('WordDocument').read(16)
                            if len(header) >= 12:
                                flags = int.from_bytes(header[10:12], 'little')
                                return bool(flags & 0x0100)  # FibBase.fEncrypted
                    return False
                except Exception:
                    return False

            return False
        except Exception as e:
            print(f"Error checking encryption: {e}")
            return False
    
    def check_macros(self) -> bool:
        try:
            ext = self.get_extension()
            
            # Skip if encrypted
            if self.encrypted:
                return False
            
            if ext in ['.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx']:
                try:
                    vba_parser = VBA_Parser(self.file_path)
                    has_macros = vba_parser.detect_vba_macros() or vba_parser.detect_xlm_macros()
                    vba_parser.close()
                    return has_macros
                except Exception:
                    pass
            
            if ext in ['.doc', '.xls', '.ppt']:
                try:
                    with olefile.OleFileIO(self.file_path) as ole:
                        # Check for typical macro storage paths
                        for stream_path in ole.listdir():
                            stream_name = '/'.join(stream_path)
                            if 'VBA' in stream_name or 'Macros' in stream_name:
                                return True
                except Exception:
                    pass
                    
            return False
        except Exception as e:
            print(f"Error checking macros: {e}")
            return False
    
    def get_language_code(self) -> str:
        try:
            if self.encrypted:
                return "unknown"
            
            ext = self.get_extension()
            
            if ext == '.docx':
                try:
                    doc = Document(self.file_path)
                    core_props = doc.core_properties
                    if getattr(core_props, 'language', None):
                        return core_props.language

                    # Fallback: check document styles for w:lang
                    w_ns = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main'
                    for style in doc.styles:
                        if hasattr(style, 'element') and style.element is not None:
                            lang_element = style.element.find('.//w:lang', {'w': w_ns})
                            if lang_element is not None:
                                lang_val = lang_element.get(f'{{{w_ns}}}val')
                                if lang_val:
                                    return lang_val
                    return "en-US"
                except Exception:
                    pass
            
            if ext in ['.xlsx', '.pptx', '.odp', '.odt', '.ods']:
                try:
                    with zipfile.ZipFile(self.file_path) as zf:
                        # Check core.xml for language info
                        if 'docProps/core.xml' in zf.namelist():
                            with zf.open('docProps/core.xml') as core_file:
                                tree = ET.parse(core_file)
                                ns = {'dc': 'http://purl.org/dc/elements/1.1/'}
                                lang_elem = tree.find('.//dc:language', ns)
                                if lang_elem is not None and lang_elem.text:
                                    return lang_elem.text
                except Exception:
                    pass
            
            if ext in ['.doc', '.xls', '.ppt']:
                try:
                    with olefile.OleFileIO(self.file_path) as ole:
                        if ole.exists('\x05SummaryInformation'):
                            info = ole.getproperties('\x05SummaryInformation')
                            # Language ID is often stored in property 0x0013 (PIDSI_LANGUAGE)
                            if 0x13 in info:
                                lang_id = info[0x13]
                                # Map common language IDs to codes
                                lang_map = {
                                    0x0409: "en-US",
                                    0x0809: "en-GB",
                                    0x0c0a: "es-ES",
                                    0x040c: "fr-FR",
                                    0x0407: "de-DE"
                                }
                                if isinstance(lang_id, int):
                                    return lang_map.get(lang_id, f"lang-{lang_id:04x}")
                                return str(lang_id)
                except Exception:
                    pass
            
            # Default to English if we couldn't detect
            return "en-US"
        except Exception as e:
            print(f"Error getting language code: {e}")
            return "en-US"
    
    def convert_to_pdf(self) -> Optional[str]:
        if self.encrypted:
            return None

        if self.get_extension() == '.docx':
            return self._convert_doc_to_pdf()
        return None

    def _convert_doc_to_pdf(self) -> Optional[str]:
        try:
            from reportlab.lib.pagesizes import letter
            from reportlab.platypus import SimpleDocTemplate, Paragraph
            from reportlab.lib.styles import getSampleStyleSheet

            if self.get_extension() == '.docx':
                docx_doc = Document(self.file_path)
                styles = getSampleStyleSheet()
                elements = [
                    Paragraph(html.escape(paragraph.text), styles['Normal'])
                    for paragraph in docx_doc.paragraphs
                    if paragraph.text.strip()
                ]
                if not elements:
                    return None

                with tempfile.NamedTemporaryFile(suffix='.pdf', delete=False) as tmp:
                    pdf_path = tmp.name

                pdf_doc = SimpleDocTemplate(pdf_path, pagesize=letter)
                pdf_doc.build(elements)
                return pdf_path

        except Exception as e:
            print(f"Error converting DOC to PDF: {e}")
        return None
    
    def extract_pdf_page_count(self, pdf_path: str) -> int:
        try:
            from PyPDF2 import PdfReader
            reader = PdfReader(pdf_path)
            return len(reader.pages)
        except Exception as e:
            print(f"Error counting PDF pages: {e}")
            return 0
        finally:
            # Clean up the temporary PDF file
            if os.path.exists(pdf_path):
                try:
                    os.remove(pdf_path)
                except Exception:
                    pass
    
    def get_page_count(self) -> int:
        try:
            if self.encrypted:
                return 0
            
            # First try: Convert to PDF and get page count
            pdf_path = self.convert_to_pdf()
            if pdf_path and os.path.exists(pdf_path):
                return self.extract_pdf_page_count(pdf_path)
                
            # Second try: Use format-specific methods if PDF conversion failed
            ext = self.get_extension()
            
            # DOCX files
            if ext == '.docx':
                try:
                    doc = Document(self.file_path)
                    # Better estimation: look for section breaks
                    section_count = len(doc.sections)
                    if section_count > 1:
                        return section_count
                        
                    # Fallback: estimate based on paragraphs
                    paragraphs_per_page = 15  # Rough estimate
                    return max(1, len(doc.paragraphs) // paragraphs_per_page)
                except Exception:
                    pass
            
            # PPTX files (count slides)
            elif ext == '.pptx':
                try:
                    with zipfile.ZipFile(self.file_path) as zf:
                        # Count presentation slides
                        slide_count = 0
                        for file_info in zf.infolist():
                            if file_info.filename.startswith('ppt/slides/slide') and file_info.filename.endswith('.xml'):
                                slide_count += 1
                        return slide_count if slide_count > 0 else 1
                except Exception:
                    pass
            
            # XLSX files (count sheets)
            elif ext == '.xlsx':
                try:
                    with zipfile.ZipFile(self.file_path) as zf:
                        if 'xl/workbook.xml' in zf.namelist():
                            with zf.open('xl/workbook.xml') as wb_file:
                                tree = ET.parse(wb_file)
                                ns = {'s': 'http://schemas.openxmlformats.org/spreadsheetml/2006/main'}
                                sheets = tree.findall(".//s:sheet", ns)
                                return len(sheets) if sheets else 1
                except Exception:
                    pass
            
            # ODT files (OpenOffice/LibreOffice Writer)
            elif ext == '.odt':
                try:
                    with zipfile.ZipFile(self.file_path) as zf:
                        # Check for page count in meta.xml
                        if 'meta.xml' in zf.namelist():
                            with zf.open('meta.xml') as meta_file:
                                tree = ET.parse(meta_file)
                                meta_ns = 'urn:oasis:names:tc:opendocument:xmlns:meta:1.0'
                                ns = {'meta': meta_ns}
                                page_count_elem = tree.find(".//meta:document-statistic", ns)
                                if page_count_elem is not None:
                                    page_count = (
                                        page_count_elem.get(f'{{{meta_ns}}}page-count')
                                        or page_count_elem.get('page-count')
                                    )
                                    if page_count and page_count.isdigit():
                                        return int(page_count)
                                        
                        # Fallback to content analysis
                        if 'content.xml' in zf.namelist():
                            with zf.open('content.xml') as content_file:
                                content = content_file.read().decode('utf-8')
                                paragraphs = content.count('<text:p')
                                return max(1, paragraphs // 15)  # Rough estimate
                except Exception:
                    pass
            
            # ODP files (OpenOffice/LibreOffice Impress)
            elif ext == '.odp':
                try:
                    with zipfile.ZipFile(self.file_path) as zf:
                        # Count draw:page elements
                        if 'content.xml' in zf.namelist():
                            with zf.open('content.xml') as content_file:
                                content = content_file.read().decode('utf-8')
                                pages = content.count('<draw:page')
                                return pages if pages > 0 else 1
                except Exception:
                    pass
            
            # ODS files (OpenOffice/LibreOffice Calc)
            elif ext == '.ods':
                try:
                    with zipfile.ZipFile(self.file_path) as zf:
                        # Count table:table elements
                        if 'content.xml' in zf.namelist():
                            with zf.open('content.xml') as content_file:
                                content = content_file.read().decode('utf-8')
                                tables = content.count('<table:table')
                                return tables if tables > 0 else 1
                except Exception:
                    pass
            
            # Old binary formats
            elif ext in ['.doc', '.ppt', '.xls']:
                try:
                    # For binary formats, try basic structure analysis
                    if ext == '.doc':
                        with olefile.OleFileIO(self.file_path) as ole:
                            if ole.exists('\x05SummaryInformation'):
                                props = ole.getproperties('\x05SummaryInformation')
                                page_count = props.get(0x0E)  # PIDSI_PAGECOUNT
                                if isinstance(page_count, int) and page_count > 0:
                                    return page_count
                            if ole.exists('WordDocument'):
                                stream_size = ole.get_size('WordDocument')
                                return max(1, stream_size // 3500)
                        return 1
                    
                    elif ext == '.ppt':
                        with olefile.OleFileIO(self.file_path) as ole:
                            # Look for slides in the directory structure
                            slide_count = 0
                            for entry in ole.listdir():
                                path = '/'.join(entry)
                                if 'Slide' in path:
                                    slide_count += 1
                            return max(1, slide_count // 2)  # Rough estimate, adjust as needed
                    
                    elif ext == '.xls':
                        with olefile.OleFileIO(self.file_path) as ole:
                            # Look for sheets in the Workbook stream
                            sheet_count = 0
                            if ole.exists('Workbook'):
                                with ole.openstream('Workbook') as stream:
                                    content = stream.read()
                                    # Count BOF records (rough estimate)
                                    bof_markers = content.count(b'\x09\x08')  # BOF record marker
                                    sheet_count = max(1, bof_markers - 1)  # Subtract 1 for workbook BOF
                            return sheet_count if sheet_count > 0 else 1
                except Exception:
                    pass
            
            # If all methods fail, return a default value
            return 1
            
        except Exception as e:
            print(f"Error getting page count: {e}")
            return 1
        
    def get_office_metadata(self) -> Dict:
        return {
            'language': self.language_code,
            'pages': self.page_count,
            'encrypted': self.encrypted,
            'macros': self.has_macros,
            'password_protected': self.password_protected
        }
import collections
import datetime
import ipaddress
import math
import os
import re
import shutil
import subprocess
from typing import Dict, List, Optional

import pefile
import tldextract

from file import File

_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())
_ASCII_STRING_RE = re.compile(rb'[\x20-\x7e]{4,}')


class PEFile(File):
    """Static analyzer for Windows Portable Executable (PE) binaries."""

    def __init__(self, file_path: str):
        super().__init__(file_path)
        self.pe = None
        try:
            self.pe = pefile.PE(file_path)
        except pefile.PEFormatError:
            pass  # Handle invalid PE files gracefully

    def extract_strings(self) -> List[str]:
        if shutil.which('strings'):
            try:
                result = subprocess.run(['strings', self.file_path], capture_output=True, text=True, check=True)
                return result.stdout.splitlines()
            except (subprocess.CalledProcessError, FileNotFoundError):
                pass
        return self.extract_strings_python()

    def extract_strings_python(self) -> List[str]:
        with open(self.file_path, 'rb') as f:
            data = f.read()
        return [match.decode('ascii') for match in _ASCII_STRING_RE.findall(data)]

    def find_network_indicators(self) -> Dict[str, List[str]]:
        strings = self.extract_strings()
        urls = []
        domains = []
        ips = []

        url_pattern = re.compile(r'https?://[^\s/$.?#<>"{}\\]+\.[^\s<>"{}\\]*', re.IGNORECASE)
        ipv4_pattern = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
        ipv6_pattern = re.compile(r'(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}')

        for s in strings:
            urls.extend(url_pattern.findall(s))

            for ip_candidate in ipv4_pattern.findall(s) + ipv6_pattern.findall(s):
                try:
                    ipaddress.ip_address(ip_candidate)
                    ips.append(ip_candidate)
                except ValueError:
                    pass

            for part in re.split(r'[^a-zA-Z0-9.-]', s):
                cleaned = part.strip('.-')
                if '.' not in cleaned:
                    continue
                ext = _TLD_EXTRACTOR(cleaned)
                if ext.domain and ext.suffix and len(ext.domain) >= 2 and len(ext.suffix) > 1:
                    domains.append(cleaned)

        return {
            'urls': sorted(set(urls)),
            'domains': sorted(set(domains)),
            'ips': sorted(set(ips)),
        }

    def get_pe_header_info(self) -> Optional[Dict]:
        if not self.pe:
            return None

        info = {}
        
        info['architecture'] = 'x64' if self.pe.FILE_HEADER.Machine == 0x8664 else 'x86' if self.pe.FILE_HEADER.Machine == 0x014C else 'Unknown'
        
        with open(self.file_path, 'rb') as f:
            info['entropy'] = self._calculate_entropy(f.read())
        
        info['file_size'] = os.path.getsize(self.file_path)
        
        sections = []
        for section in self.pe.sections:
            try:
                section_data = section.get_data()
            except Exception:
                section_data = b''
            sections.append({
                'name': section.Name.decode('utf-8', errors='ignore').strip('\x00'),
                'entropy': self._calculate_entropy(section_data),
                'virtual_size': section.Misc_VirtualSize,
                'raw_size': section.SizeOfRawData
            })
        info['sections'] = sections

        info['compile_date'] = datetime.datetime.fromtimestamp(
            self.pe.FILE_HEADER.TimeDateStamp,
            tz=datetime.timezone.utc
        ).isoformat()

        info['imports'] = sorted(set(
            entry.dll.decode('utf-8', errors='ignore').strip('\x00')
            for entry in self.pe.DIRECTORY_ENTRY_IMPORT
        )) if hasattr(self.pe, 'DIRECTORY_ENTRY_IMPORT') else []

        return info

    def _calculate_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy for given data."""
        if not data:
            return 0.0
        frequencies = collections.Counter(data)
        entropy = 0.0
        total = len(data)
        for count in frequencies.values():
            p = count / total
            entropy -= p * math.log2(p)
        return entropy

    def check_packing(self) -> Dict:
        packing_info = {'packed': False, 'packer': None, 'packed_reason': None}
        if not self.pe:
            return packing_info

        packer_section_signatures = {
            'UPX': ['UPX0', 'UPX1'],
            'ASPack': ['.aspack'],
            'MPRESS': ['MPRESS'],
            'NeoLite': ['.neolit'],
            'PECompact': ['PEC2TO'],
            'FSG': ['.fsg'],
            'Petite': ['petite'],
            'Themida': ['.themida'],
            'Armadillo': ['armagmard'],
            'NsPack': ['nsp0', 'nsp1', 'nsp2'],
            'PELock': ['PELock'],
        }

        packer_data_signatures = {
            'UPX': [b'UPX!'],
            'ASPack': [b'ASPack'],
            'MPRESS': [b'MPRESS'],
        }

        # Check section names for known packers
        section_names = [s.Name.decode('utf-8', errors='ignore').strip('\x00') for s in self.pe.sections]
        for packer, sigs in packer_section_signatures.items():
            if any(any(sig.lower() in name.lower() for sig in sigs) for name in section_names):
                packing_info.update({
                    'packed': True,
                    'packer': packer,
                    'packed_reason': f"Section name matches known packer signature: {packer}",
                })
                return packing_info

        # Check data sections for packer-specific strings
        for packer, sigs in packer_data_signatures.items():
            for sig in sigs:
                for section in self.pe.sections:
                    data = section.get_data()
                    if sig in data:
                        packing_info.update({
                            'packed': True,
                            'packer': packer,
                            'packed_reason': f"Data section contains known packer signature: {packer}",
                        })
                        return packing_info

        reasons: List[str] = []

        # Locate the entry point section
        ep = self.pe.OPTIONAL_HEADER.AddressOfEntryPoint
        ep_section = None
        for section in self.pe.sections:
            if section.contains_rva(ep):
                ep_section = section
                break

        # Check entry point section's entropy
        if ep_section:
            ep_data = ep_section.get_data()
            if self._calculate_entropy(ep_data) > 7.0:
                reasons.append("Entry point section has high entropy (>7.0).")

        # Check all sections for very high entropy (>7.2)
        for section in self.pe.sections:
            if self._calculate_entropy(section.get_data()) > 7.2:
                section_name = section.Name.decode('utf-8', errors='ignore').strip('\x00')
                reasons.append(f"Section '{section_name}' has very high entropy (>7.2).")
                break

        # Check if entry point section is writable and executable (W^X)
        if ep_section:
            characteristics = ep_section.Characteristics
            writable = characteristics & 0x80000000  # IMAGE_SCN_MEM_WRITE
            executable = characteristics & 0x20000000  # IMAGE_SCN_MEM_EXECUTE
            if writable and executable:
                reasons.append("Entry point section is writable and executable (W^X).")

        if reasons:
            packing_info['packed'] = True
            packing_info['packed_reason'] = " ".join(reasons)

        return packing_info

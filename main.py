import argparse
import datetime
import html
import os
import sys
from typing import Any, Dict, List

import file
from compressed_file import CompressedFile
from file import File
from office_file import OfficeFile
from pdf_file import PDFFile
from pe_file import PEFile


def open_file(file_path: str) -> File:
    """Factory function that resolves a file path to its specialized File subclass."""
    temp_file = File(file_path)

    ext = temp_file.actual_extension.lower() if temp_file.actual_extension else None

    if temp_file.mime_type in file.pe_mime_types or (ext and ext in file.pe_extensions):
        return PEFile(file_path)
    if ext and ext in file.office_extensions:
        return OfficeFile(file_path)
    if temp_file.is_compressed():
        return CompressedFile(file_path)
    if ext == ".pdf":
        return PDFFile(file_path)

    return temp_file


def analyze_file(file_obj: File) -> Dict[str, Any]:
    """Run type-specific static analysis once and return structured results."""
    analysis_data: Dict[str, Any] = {}

    if isinstance(file_obj, CompressedFile):
        analysis_data["compressed_password"] = file_obj.is_password_protected()

    if isinstance(file_obj, PDFFile):
        pdf_info = file_obj.find_urls_ips_domains()
        analysis_data.update({
            "pdf_password": file_obj.is_password_protected(),
            "pdf_text_length": len(file_obj.text),
            "pdf_urls": pdf_info.get("urls", []),
            "pdf_ips": pdf_info.get("ip_addresses", []),
            "pdf_domains": pdf_info.get("domain_names", []),
        })

    if isinstance(file_obj, OfficeFile):
        analysis_data.update({
            "office_lang": file_obj.language_code,
            "office_pages": file_obj.page_count,
            "office_encrypted": file_obj.encrypted,
            "office_macros": file_obj.has_macros,
        })

    if isinstance(file_obj, PEFile):
        pe_indicators = file_obj.find_network_indicators()
        pe_header = file_obj.get_pe_header_info() or {}
        packing = file_obj.check_packing()
        analysis_data.update({
            "pe_urls": pe_indicators.get("urls", []),
            "pe_ips": pe_indicators.get("ips", []),
            "pe_domains": pe_indicators.get("domains", []),
            "pe_arch": pe_header.get("architecture"),
            "pe_entropy": pe_header.get("entropy"),
            "pe_size": pe_header.get("file_size"),
            "pe_sections": pe_header.get("sections", []),
            "pe_compile_date": pe_header.get("compile_date"),
            "pe_imports": pe_header.get("imports", []),
            "pe_packed": packing.get("packed", False),
            "pe_packer": packing.get("packer"),
            "pe_packed_reason": packing.get("packed_reason"),
        })

    return analysis_data


def _esc(value: Any) -> str:
    return html.escape(str(value)) if value is not None else "N/A"


def _render_list_items(items: List[str], truncate: bool = False) -> str:
    if not items:
        return '<li class="list-group-item text-muted">None detected</li>'
    cls = "list-group-item text-truncate" if truncate else "list-group-item"
    return "".join(f'<li class="{cls}" title="{_esc(item)}">{_esc(item)}</li>' for item in items)


def generate_file_section(file_obj: File, analysis_data: Dict[str, Any]) -> str:
    """Generates the HTML section for a single file's analysis."""
    file_basename = os.path.basename(file_obj.file_path)
    mismatch_alert = ""
    if file_obj.has_extension_mismatch():
        mismatch_alert = (
            '<div class="alert alert-warning mt-2 mb-0">'
            f'<strong>Extension Mismatch Detected:</strong> Declared as '
            f'<code>{_esc(file_obj.declared_extension)}</code>, '
            f'but magic bytes indicate <code>{_esc(file_obj.actual_extension)}</code>.'
            "</div>"
        )

    section_html = f"""
    <div class="card hover-shadow mb-4">
        <div class="card-header bg-primary text-white">
            <h2 class="mb-0">File Analysis Report - {_esc(file_basename)}</h2>
        </div>
        <div class="card-body">
            <!-- Basic File Info -->
            <div class="mb-4">
                <h3 class="section-title">Basic Information</h3>
                <dl class="row">
                    <dt class="col-sm-3">File Name</dt>
                    <dd class="col-sm-9">{_esc(file_basename)}</dd>

                    <dt class="col-sm-3">MIME Type</dt>
                    <dd class="col-sm-9"><code>{_esc(file_obj.mime_type)}</code></dd>

                    <dt class="col-sm-3">Detected Type</dt>
                    <dd class="col-sm-9">{_esc(file_obj.description)}</dd>

                    <dt class="col-sm-3">Declared Extension</dt>
                    <dd class="col-sm-9">{_esc(file_obj.declared_extension or 'None')}</dd>

                    <dt class="col-sm-3">Actual Extension</dt>
                    <dd class="col-sm-9">{_esc(file_obj.actual_extension or 'Unknown')}</dd>
                </dl>
                {mismatch_alert}
            </div>
    """

    # Compressed file analysis
    if isinstance(file_obj, CompressedFile):
        is_protected = analysis_data.get("compressed_password")
        if is_protected is None:
            alert_cls, status_text = "alert-secondary", "Unknown"
        elif is_protected:
            alert_cls, status_text = "alert-warning", "Yes"
        else:
            alert_cls, status_text = "alert-success", "No"
        section_html += f"""
            <div class="mb-4">
                <h3 class="section-title">Compression Analysis</h3>
                <div class="alert {alert_cls}">
                    Password Protection: {status_text}
                </div>
            </div>
        """

    # PDF file analysis
    if isinstance(file_obj, PDFFile):
        is_protected = analysis_data.get("pdf_password")
        section_html += f"""
            <div class="mb-4">
                <h3 class="section-title">PDF Analysis</h3>
                <div class="alert {'alert-warning' if is_protected else 'alert-success'}">
                    Password Protected: {'Yes' if is_protected else 'No'}
                </div>

                <h5>Extracted Indicators</h5>
                <div class="row">
                    <div class="col-md-4">
                        <div class="card">
                            <div class="card-header">URLs</div>
                            <ul class="list-group list-group-flush">
                                {_render_list_items(analysis_data.get('pdf_urls', []), truncate=True)}
                            </ul>
                        </div>
                    </div>
                    <div class="col-md-4">
                        <div class="card">
                            <div class="card-header">IP Addresses</div>
                            <ul class="list-group list-group-flush">
                                {_render_list_items(analysis_data.get('pdf_ips', []))}
                            </ul>
                        </div>
                    </div>
                    <div class="col-md-4">
                        <div class="card">
                            <div class="card-header">Domains</div>
                            <ul class="list-group list-group-flush">
                                {_render_list_items(analysis_data.get('pdf_domains', []))}
                            </ul>
                        </div>
                    </div>
                </div>
            </div>
        """

    # Office file analysis
    if isinstance(file_obj, OfficeFile):
        encrypted = analysis_data.get("office_encrypted")
        macros = analysis_data.get("office_macros")
        section_html += f"""
            <div class="mb-4">
                <h3 class="section-title">Office Document Analysis</h3>
                <div class="row">
                    <div class="col-md-6">
                        <dl class="row">
                            <dt class="col-sm-6">Language Code</dt>
                            <dd class="col-sm-6">{_esc(analysis_data.get('office_lang'))}</dd>

                            <dt class="col-sm-6">Page Count</dt>
                            <dd class="col-sm-6">{_esc(analysis_data.get('office_pages'))}</dd>
                        </dl>
                    </div>
                    <div class="col-md-6">
                        <div class="alert {'alert-danger' if encrypted else 'alert-success'}">
                            Encryption: {'Enabled' if encrypted else 'Disabled'}
                        </div>
                        <div class="alert {'alert-danger' if macros else 'alert-success'}">
                            Macros Detected: {'Yes' if macros else 'No'}
                        </div>
                    </div>
                </div>
            </div>
        """

    # PE file analysis
    if isinstance(file_obj, PEFile):
        entropy = analysis_data.get("pe_entropy")
        entropy_display = f"{entropy:.2f}" if isinstance(entropy, (int, float)) else "N/A"
        imports = analysis_data.get("pe_imports", [])
        imports_html = (
            "".join(f"<li>{_esc(imp)}</li>" for imp in imports)
            if imports
            else '<li class="text-muted">None</li>'
        )
        sections_rows = "".join(
            f"<tr><td>{_esc(s['name'])}</td><td>{s['entropy']:.2f}</td>"
            f"<td>{_esc(s['virtual_size'])}</td><td>{_esc(s['raw_size'])}</td></tr>"
            for s in analysis_data.get("pe_sections", [])
        )
        packed = analysis_data.get("pe_packed")
        packer = analysis_data.get("pe_packer")
        packed_reason = analysis_data.get("pe_packed_reason")

        section_html += f"""
            <div class="mb-4">
                <h3 class="section-title">PE File Analysis</h3>
                <h5>Network Indicators</h5>
                <div class="row mb-4">
                    <div class="col-md-4">
                        <div class="card">
                            <div class="card-header">URLs</div>
                            <ul class="list-group list-group-flush">
                                {_render_list_items(analysis_data.get('pe_urls', []), truncate=True)}
                            </ul>
                        </div>
                    </div>
                    <div class="col-md-4">
                        <div class="card">
                            <div class="card-header">IP Addresses</div>
                            <ul class="list-group list-group-flush">
                                {_render_list_items(analysis_data.get('pe_ips', []))}
                            </ul>
                        </div>
                    </div>
                    <div class="col-md-4">
                        <div class="card">
                            <div class="card-header">Domains</div>
                            <ul class="list-group list-group-flush">
                                {_render_list_items(analysis_data.get('pe_domains', []))}
                            </ul>
                        </div>
                    </div>
                </div>

                <h5>Header Information</h5>
                <div class="row mb-4">
                    <div class="col-md-4">
                        <dl class="row">
                            <dt class="col-sm-6">Architecture</dt>
                            <dd class="col-sm-6">{_esc(analysis_data.get('pe_arch'))}</dd>

                            <dt class="col-sm-6">Entropy</dt>
                            <dd class="col-sm-6">{entropy_display}</dd>

                            <dt class="col-sm-6">File Size</dt>
                            <dd class="col-sm-6">{_esc(analysis_data.get('pe_size'))} bytes</dd>

                            <dt class="col-sm-6">Compile Date</dt>
                            <dd class="col-sm-6">{_esc(analysis_data.get('pe_compile_date'))}</dd>

                            <dt class="col-sm-6">Imports</dt>
                            <dd class="col-sm-6">
                                <ul class="list-unstyled mb-0">
                                    {imports_html}
                                </ul>
                            </dd>
                        </dl>
                    </div>
                    <div class="col-md-8">
                        <div class="card">
                            <div class="card-header">Sections</div>
                            <table class="table table-sm table-striped mb-0">
                                <thead>
                                    <tr>
                                        <th>Name</th>
                                        <th>Entropy</th>
                                        <th>Virtual Size</th>
                                        <th>Raw Size</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {sections_rows}
                                </tbody>
                            </table>
                        </div>
                    </div>
                </div>

                <h5>Packing Information</h5>
                <div class="alert {'alert-danger' if packed else 'alert-success'}">
                    Packed: {'Yes' if packed else 'No'}
                    {f'<br>Packer: {_esc(packer)}' if packer else ''}
                    {f'<br>Reason: {_esc(packed_reason)}' if packed_reason else ''}
                </div>
            </div>
        """

    section_html += f"""
        </div>
        <div class="card-footer text-muted text-center">
            Report generated on {datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
        </div>
    </div>
    """
    return section_html


def generate_combined_html_report(sections: List[str], output_path: str) -> str:
    """
    Generates a combined HTML report from a list of file analysis sections.
    If output_path is a directory, saves as 'analysis_report.html' inside it.
    """
    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Combined File Analysis Report</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.1.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <style>
        .card {{ margin-bottom: 20px; }}
        .monospace {{ font-family: 'Courier New', monospace; }}
        .section-title {{ border-bottom: 2px solid #007bff; padding-bottom: 5px; }}
        .hover-shadow:hover {{ box-shadow: 0 .5rem 1rem rgba(0,0,0,.15)!important; }}
    </style>
</head>
<body class="bg-light">
    <div class="container mt-5 mb-5">
        <h1 class="mb-4 text-center">Combined File Analysis Report</h1>
        {''.join(sections)}
    </div>
    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.1.3/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>
"""
    if os.path.isdir(output_path):
        report_path = os.path.join(output_path, "analysis_report.html")
    else:
        report_path = output_path
        parent_dir = os.path.dirname(os.path.abspath(report_path))
        if parent_dir:
            os.makedirs(parent_dir, exist_ok=True)

    with open(report_path, "w", encoding="utf-8") as f:
        f.write(html_doc)
    return report_path


def print_console_summary(file_obj: File, analysis_data: Dict[str, Any]) -> None:
    """Print a concise CLI summary for a single analyzed file."""
    print(f"Processing: {file_obj}")
    if file_obj.has_extension_mismatch():
        print(
            f"  [!] Extension mismatch: declared '{file_obj.declared_extension}', "
            f"actual '{file_obj.actual_extension}'"
        )

    if isinstance(file_obj, CompressedFile):
        print(
            f"  Compressed Archive ({file_obj.actual_extension}) - "
            f"Password Protected: {analysis_data.get('compressed_password')}"
        )

    if isinstance(file_obj, PDFFile):
        print(f"  PDF Password Protected: {analysis_data.get('pdf_password')}")
        print(f"  PDF Extracted Text Length: {analysis_data.get('pdf_text_length', 0)} chars")
        print(f"  PDF URLs: {analysis_data.get('pdf_urls', [])}")
        print(f"  PDF IP Addresses: {analysis_data.get('pdf_ips', [])}")
        print(f"  PDF Domains: {analysis_data.get('pdf_domains', [])}")

    if isinstance(file_obj, OfficeFile):
        print(f"  Office Metadata: {file_obj.get_office_metadata()}")

    if isinstance(file_obj, PEFile):
        print(f"  PE Architecture: {analysis_data.get('pe_arch', 'N/A')}")
        entropy = analysis_data.get("pe_entropy")
        entropy_str = f"{entropy:.2f}" if isinstance(entropy, (int, float)) else "N/A"
        print(f"  PE Entropy: {entropy_str}")
        print(
            f"  PE Packed: {analysis_data.get('pe_packed')} "
            f"(Packer: {analysis_data.get('pe_packer')}, Reason: {analysis_data.get('pe_packed_reason')})"
        )
        print(f"  PE URLs: {analysis_data.get('pe_urls', [])}")
        print(f"  PE Domains: {analysis_data.get('pe_domains', [])}")
        print(f"  PE IPs: {analysis_data.get('pe_ips', [])}")


def parse_args(argv: List[str] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="main.py",
        description="BASS - Basic Static Analysis tool for PE binaries, Office documents, PDFs, and archives.",
    )
    parser.add_argument(
        "files",
        nargs="+",
        help="One or more file paths to analyze.",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Output HTML report path or directory (defaults to analysis_report.html next to the first file).",
    )
    parser.add_argument(
        "--no-html",
        action="store_true",
        help="Skip generating the HTML report and print results to the console only.",
    )
    return parser.parse_args(argv)


def main(argv: List[str] = None) -> int:
    args = parse_args(argv)
    combined_sections: List[str] = []
    valid_output_dir = None
    processed_count = 0

    for file_path in args.files:
        if not os.path.isfile(file_path):
            print(f"File '{file_path}' does not exist. Skipping.")
            continue

        file_obj = open_file(file_path)
        analysis_data = analyze_file(file_obj)
        print_console_summary(file_obj, analysis_data)
        processed_count += 1

        if valid_output_dir is None:
            valid_output_dir = os.path.dirname(os.path.abspath(file_path))

        if not args.no_html:
            combined_sections.append(generate_file_section(file_obj, analysis_data))

    if processed_count == 0:
        print("No valid files were processed.")
        return 1

    if not args.no_html and combined_sections:
        target_output = args.output or valid_output_dir or os.getcwd()
        report_path = generate_combined_html_report(combined_sections, target_output)
        print(f"Combined report generated: {report_path}")

    return 0


if __name__ == "__main__":
    sys.exit(main())

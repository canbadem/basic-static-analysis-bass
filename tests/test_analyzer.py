import os
import shutil
import tempfile
import unittest

import msoffcrypto
from docx import Document

import main
from compressed_file import CompressedFile
from file import File
from office_file import OfficeFile
from pdf_file import PDFFile
from pe_file import PEFile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def sample_path(*parts: str) -> str:
    return os.path.join(REPO_ROOT, *parts)


class TestStaticAnalyzer(unittest.TestCase):
    def test_archive_password_detection(self):
        cases = [
            (("archives", "plain.zip"), False),
            (("archives", "password_protected.zip"), True),
            (("archives", "plain.7z"), False),
            (("archives", "password_protected.7z"), True),
            (("archives", "plain.rar"), False),
            (("archives", "password_protected.rar"), True),
        ]
        for parts, expected_protected in cases:
            path = sample_path(*parts)
            if not os.path.isfile(path):
                self.skipTest(f"Sample not present: {path}")
            f = main.open_file(path)
            self.assertIsInstance(f, CompressedFile, f"Expected CompressedFile for {path}")
            self.assertEqual(f.is_password_protected(), expected_protected, path)

    def test_pdf_analysis_and_encryption(self):
        plain = sample_path("pdfs", "plain.pdf")
        protected = sample_path("pdfs", "password_protected.pdf")
        if not (os.path.isfile(plain) and os.path.isfile(protected)):
            self.skipTest("PDF samples not present")

        f_plain = main.open_file(plain)
        self.assertIsInstance(f_plain, PDFFile)
        self.assertFalse(f_plain.is_password_protected())
        self.assertGreater(len(f_plain.text), 0)

        f_prot = main.open_file(protected)
        self.assertIsInstance(f_prot, PDFFile)
        self.assertTrue(f_prot.is_password_protected())

    def test_extension_mismatch_detection(self):
        plain_pdf = sample_path("pdfs", "plain.pdf")
        if not os.path.isfile(plain_pdf):
            self.skipTest("PDF sample not present")

        with tempfile.TemporaryDirectory() as tmpdir:
            disguised_pdf = os.path.join(tmpdir, "disguised.jpg")
            shutil.copyfile(plain_pdf, disguised_pdf)

            f = main.open_file(disguised_pdf)
            self.assertIsInstance(f, PDFFile)
            self.assertEqual(f.declared_extension, ".jpg")
            self.assertEqual(f.actual_extension, ".pdf")
            self.assertTrue(f.has_extension_mismatch())

    def test_office_analysis(self):
        docx = sample_path("office", "sample1.docx")
        doc = sample_path("office", "sample1.doc")
        xls = sample_path("office", "sample1.xls")
        if not (os.path.isfile(docx) and os.path.isfile(doc)):
            self.skipTest("Office samples not present")

        f_docx = main.open_file(docx)
        self.assertIsInstance(f_docx, OfficeFile)
        self.assertFalse(f_docx.encrypted)
        self.assertGreaterEqual(f_docx.page_count, 1)
        self.assertFalse(f_docx.is_compressed())

        f_doc = main.open_file(doc)
        self.assertIsInstance(f_doc, OfficeFile)
        self.assertFalse(f_doc.encrypted)
        self.assertFalse(f_doc.has_macros)

        if os.path.isfile(xls):
            f_xls = main.open_file(xls)
            self.assertIsInstance(f_xls, OfficeFile)
            self.assertFalse(f_xls.encrypted)

    def test_encrypted_docx_detection(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            plain_path = os.path.join(tmpdir, "plain.docx")
            enc_path = os.path.join(tmpdir, "encrypted.docx")
            doc = Document()
            doc.add_paragraph("Confidential")
            doc.save(plain_path)

            with open(plain_path, "rb") as pf, open(enc_path, "wb") as ef:
                msoffcrypto.OfficeFile(pf).encrypt("secret", ef)

            f_enc = main.open_file(enc_path)
            self.assertIsInstance(f_enc, OfficeFile)
            self.assertTrue(f_enc.encrypted)
            self.assertFalse(f_enc.has_extension_mismatch())

    def test_pe_packing_and_headers(self):
        unpacked = sample_path("pe", "unpacked", "cubism.exe")
        packed_upx = sample_path("pe", "packed", "upx_rufus.exe")
        packed_neolite = sample_path("pe", "packed", "neolite_procdump.exe")
        if not (os.path.isfile(unpacked) and os.path.isfile(packed_upx)):
            self.skipTest("PE samples not present")

        f_unpacked = main.open_file(unpacked)
        self.assertIsInstance(f_unpacked, PEFile)
        self.assertFalse(f_unpacked.check_packing()["packed"])
        header = f_unpacked.get_pe_header_info()
        self.assertIsNotNone(header)
        self.assertIn(header["architecture"], ("x86", "x64"))

        f_upx = main.open_file(packed_upx)
        self.assertIsInstance(f_upx, PEFile)
        packing = f_upx.check_packing()
        self.assertTrue(packing["packed"])
        self.assertEqual(packing["packer"], "UPX")

        if os.path.isfile(packed_neolite):
            f_neo = main.open_file(packed_neolite)
            self.assertIsInstance(f_neo, PEFile)
            neo_packing = f_neo.check_packing()
            self.assertTrue(neo_packing["packed"])
            self.assertEqual(neo_packing["packer"], "NeoLite")

    def test_corrupt_pe_handled_gracefully(self):
        with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as tmp:
            tmp.write(b"MZ" + b"\x00" * 128)
            tmp_path = tmp.name
        try:
            f = PEFile(tmp_path)
            self.assertIsNone(f.get_pe_header_info())
            self.assertFalse(f.check_packing()["packed"])
        finally:
            os.remove(tmp_path)

    def test_generic_binary_and_cpp_not_false_mismatched(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            stl_path = os.path.join(tmpdir, "mesh.stl")
            with open(stl_path, "wb") as fh:
                fh.write(b"\x00\x01\x02\x03\xff\xfe\xfd\xfcbinary_mesh")
            f_stl = main.open_file(stl_path)
            self.assertIsNone(f_stl.actual_extension)
            self.assertFalse(f_stl.has_extension_mismatch())

            cpp_path = os.path.join(tmpdir, "source.cpp")
            with open(cpp_path, "w", encoding="utf-8") as fh:
                fh.write("#include <stdio.h>\nint main(void) { return 0; }\n")
            f_cpp = main.open_file(cpp_path)
            self.assertEqual(f_cpp.actual_extension, ".cpp")
            self.assertFalse(f_cpp.has_extension_mismatch())

    def test_cli_missing_files_returns_nonzero(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            missing = os.path.join(tmpdir, "does_not_exist.bin")
            self.assertEqual(main.main(["--no-html", missing]), 1)
            self.assertEqual(main.main([missing]), 1)

    def test_extensionless_file_does_not_false_match(self):
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp.write(b"\x00\x01\x02\x03\x04\x05binarydata")
            tmp_path = tmp.name
        try:
            f = File(tmp_path)
            self.assertEqual(f.declared_extension, "")
            self.assertFalse(f.has_extension_mismatch())
        finally:
            os.remove(tmp_path)

    def test_cli_generates_escaped_html_report(self):
        sample = sample_path("pe", "cmd.exe")
        if not os.path.isfile(sample):
            self.skipTest("PE sample not present")

        with tempfile.TemporaryDirectory() as tmpdir:
            report_file = os.path.join(tmpdir, "custom_report.html")
            exit_code = main.main([sample, "-o", report_file])
            self.assertEqual(exit_code, 0)
            self.assertTrue(os.path.isfile(report_file))
            with open(report_file, "r", encoding="utf-8") as fh:
                content = fh.read()
            self.assertIn("Combined File Analysis Report", content)
            # Ensure XML tags inside extracted strings do not leak unescaped
            self.assertNotIn("</dpiAware>", content)


if __name__ == "__main__":
    unittest.main()

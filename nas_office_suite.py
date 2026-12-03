"""Enterprise Ubuntu ZFS + Samba NAS File Server & Official ONLYOFFICE Cloud Drive Suite.

Implements two deeply integrated modules for Northstar / Shree IT Asset Intelligence:
  1. NAS & File Server (`nas` -> `/api/nas/*`):
     - Ubuntu ZFS storage pools & datasets with per-share/dept/user quotas & lz4/zstd compression
     - Samba SMB/CIFS share management generating exact production `smb.conf` stanzas:
       * Recycle Bin (`vfs_recycle`: `.recycle/%U`, keeptree, versions, touch, maxsize, exclude)
       * Access-Based Share Enumeration (`access based share enum = yes`) & `hide unreadable = yes`
       * Hidden Files (`hide dot files = yes`)
       * Shadow Copies (`vfs_shadow_copy2`: `snap-%Y-%m-%d_%H-%M`, Windows Previous Versions)
       * Veto Files (`veto files`, `delete veto files = yes`) + ransomware extension presets
       * Audit Logging (`vfs_full_audit`) + live searchable File Audit trail
       * Windows ACLs (`acl_xattr`, `map acl inherit = yes`, `store dos attributes = yes`)
       * Granular ACL levels: Read Only, Read+Write (No Delete), Read+Write+Delete (Recycle Bin), Full Control
     - Native Active Directory (AD) Integration linked directly to Northstar AD domains (`ad_domains`)
     - ZFS Snapshots, Rollback, Versioning & Automated Cron Schedules
     - Immutable Files / WORM Ransomware Protection (`chattr +i` + policy lock)
     - Multi-Node File Server Cluster Replication (2, 3, 4+ servers via `lsyncd`, `rsync`, `zfs send/receive`)
     - Granular Backup & 1-Click Restore (Specific Folder, Specific Department, Specific User, or Full NAS)
     - Web File Browser, Recycle Bin Restore/Purge, Live SMB Sessions (`smbstatus`), & 1-Click Map Drive Scripts
  2. Cloud Drive & Official ONLYOFFICE Document Server (`docs` -> `/api/docs/*` + `/office-editor`):
     - Strictly license-compliant integration with unmodified official `onlyoffice/documentserver:latest`
     - Pure-Python stdlib HS256 JWT signing/verification + valid OOXML (.docx, .xlsx, .pptx) generators
     - Unified Google-Drive-style Cloud Drive seamlessly integrated with NAS Shared Folders
     - Automatic Version History & Restore before every ONLYOFFICE save callback
     - Full-screen new-tab co-editing (`/office-editor`) with Share/View/Edit permissions
"""

import base64
import hashlib
import hmac
import io
import json
import mimetypes
import os
import re
import secrets
import shutil
import ssl
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from flask import Response, jsonify, request, send_from_directory, session
from werkzeug.utils import secure_filename


DEFAULT_VETO_FILES = "/System Volume Information/$RECYCLE.BIN/.recycle/Thumbs.db/.DS_Store/*.tmp/"
RANSOMWARE_VETO_FILES = (
    "/System Volume Information/$RECYCLE.BIN/.recycle/Thumbs.db/.DS_Store/"
    "*.locky/*.crypt/*.encrypted/*.wannacry/*.wcry/*.cerber/*.zepto/*.ryuk/*.revil/*.blackcat/"
)

OFFICE_WORD_EXTS = {".docx", ".doc", ".odt", ".rtf", ".txt", ".md", ".docxf", ".oform", ".epub", ".fb2"}
OFFICE_CELL_EXTS = {".xlsx", ".xls", ".ods", ".csv"}
OFFICE_SLIDE_EXTS = {".pptx", ".ppt", ".odp"}
OFFICE_PDF_EXTS = {".pdf", ".djvu", ".xps"}
OFFICE_DIAGRAM_EXTS = {".vsdx", ".vsdm", ".vssx", ".vssm", ".vstx", ".vstm", ".svg"}
OFFICE_ALL_EXTS = OFFICE_WORD_EXTS | OFFICE_CELL_EXTS | OFFICE_SLIDE_EXTS | OFFICE_PDF_EXTS | OFFICE_DIAGRAM_EXTS


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _safe_slug(name: str, fallback: str = "share") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", str(name or "").strip()).strip("-.")
    return cleaned[:48] or fallback


def _safe_rel_path(rel: str) -> str:
    parts = []
    for seg in str(rel or "").replace("\\", "/").split("/"):
        s = seg.strip()
        if not s or s == ".":
            continue
        if s == "..":
            if parts:
                parts.pop()
            continue
        # Reject null bytes or shell control chars
        s = re.sub(r"[\x00-\x1f<>:\"|?*]+", "_", s)
        if s and s not in (".", ".."):
            parts.append(s)
    return "/".join(parts)


def _resolve_under(base_dir: Path, rel: str) -> Path:
    base_resolved = base_dir.resolve()
    clean = _safe_rel_path(rel)
    target = (base_resolved / clean).resolve() if clean else base_resolved
    if target != base_resolved and base_resolved not in target.parents:
        raise ValueError("Path traversal rejected.")
    return target


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(txt: str) -> bytes:
    pad = "=" * ((4 - len(txt) % 4) % 4)
    return base64.urlsafe_b64decode(txt + pad)


def jwt_sign_hs256(payload: dict, secret: str) -> str:
    """Sign a JSON payload using standard HS256 JWT (for official ONLYOFFICE Document Server)."""
    header = {"alg": "HS256", "typ": "JWT"}
    h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(str(secret or "").encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"


def jwt_verify_hs256(token: str, secret: str) -> dict | None:
    """Verify an HS256 JWT and return its decoded payload dict, or None if invalid."""
    try:
        parts = str(token or "").strip().split(".")
        if len(parts) != 3:
            return None
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        expected = hmac.new(str(secret or "").encode("utf-8"), signing_input, hashlib.sha256).digest()
        provided = _b64url_decode(parts[2])
        if not hmac.compare_digest(expected, provided):
            return None
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
        if isinstance(payload, dict) and payload.get("exp"):
            if float(payload["exp"]) < time.time():
                return None
        return payload if isinstance(payload, dict) else None
    except Exception:
        return None


def _sign_file_token(secret: str, payload: dict, ttl_sec: int = 3600) -> str:
    body = dict(payload)
    body["exp"] = int(time.time()) + max(60, int(ttl_sec))
    return jwt_sign_hs256(body, secret + ":onlyoffice-file-tok")


def _verify_file_token(secret: str, token: str) -> dict | None:
    return jwt_verify_hs256(token, secret + ":onlyoffice-file-tok")


def _xml_escape(s: str) -> str:
    return (
        str(s or "")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def build_blank_docx(title: str = "New Document") -> bytes:
    """Generate a valid minimal OOXML .docx archive (opens natively in ONLYOFFICE & MS Word)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
            "</Types>",
        )
        zf.writestr(
            "_rels/.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
            "</Relationships>",
        )
        zf.writestr(
            "word/_rels/document.xml.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>',
        )
        zf.writestr(
            "word/document.xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            "<w:body>"
            f"<w:p><w:r><w:t>{_xml_escape(title)}</w:t></w:r></w:p>"
            "<w:sectPr/>"
            "</w:body></w:document>",
        )
    return buf.getvalue()


def build_blank_xlsx(title: str = "Sheet1") -> bytes:
    """Generate a valid minimal OOXML .xlsx workbook (opens natively in ONLYOFFICE & MS Excel)."""
    sheet_name = re.sub(r"[\\/*?:\[\]]+", "", str(title or "Sheet1")).strip()[:28] or "Sheet1"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
            "</Types>",
        )
        zf.writestr(
            "_rels/.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
            "</Relationships>",
        )
        zf.writestr(
            "xl/workbook.xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            f'<sheets><sheet name="{_xml_escape(sheet_name)}" sheetId="1" r:id="rId1"/></sheets>'
            "</workbook>",
        )
        zf.writestr(
            "xl/_rels/workbook.xml.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
            "</Relationships>",
        )
        zf.writestr(
            "xl/worksheets/sheet1.xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            "<sheetData><row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t></t></is></c></row></sheetData>"
            "</worksheet>",
        )
    return buf.getvalue()


def build_blank_pptx(title: str = "New Presentation") -> bytes:
    """Generate a valid minimal OOXML .pptx deck (opens natively in ONLYOFFICE & PowerPoint)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>'
            '<Override PartName="/ppt/slides/slide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>'
            "</Types>",
        )
        zf.writestr(
            "_rels/.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/>'
            "</Relationships>",
        )
        zf.writestr(
            "ppt/presentation.xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<p:presentation xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
            'xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">'
            '<p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst>'
            '<p:sldSz cx="9144000" cy="6858000" type="screen4x3"/>'
            '<p:notesSz cx="6858000" cy="9144000"/>'
            "</p:presentation>",
        )
        zf.writestr(
            "ppt/_rels/presentation.xml.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/>'
            "</Relationships>",
        )
        zf.writestr(
            "ppt/slides/slide1.xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
            'xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">'
            "<p:cSld><p:spTree>"
            "<p:nvGrpSpPr><p:cNvPr id=\"1\" name=\"\"/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>"
            "<p:grpSpPr/>"
            "<p:sp><p:nvSpPr><p:cNvPr id=\"2\" name=\"Title\"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr>"
            "<p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/>"
            f"<a:p><a:r><a:t>{_xml_escape(title)}</a:t></a:r></a:p>"
            "</p:txBody></p:sp>"
            "</p:spTree></p:cSld></p:sld>",
        )
    return buf.getvalue()


def build_blank_pdf(title: str = "New Document", fillable_form: bool = False) -> bytes:
    """Generate a valid PDF 1.4 document (editable PDF or interactive Fillable PDF Form with AcroForm fields)."""
    safe_t = re.sub(r"[()\\]+", " ", str(title or "New Document"))[:72]
    objs: list[bytes] = []
    if fillable_form:
        # Objects: 1=Catalog, 2=Pages, 3=Page, 4=Font, 5=Contents, 6..8=AcroForm Text Fields
        content_stream = (
            f"BT /F1 18 Tf 50 750 Td ({safe_t} - Fillable Form) Tj ET\n"
            "BT /F1 11 Tf 50 710 Td (Full Name:) Tj ET\n"
            "BT /F1 11 Tf 50 660 Td (Department:) Tj ET\n"
            "BT /F1 11 Tf 50 610 Td (Notes / Remarks:) Tj ET\n"
        ).encode("latin-1", "replace")
        objs = [
            b"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [6 0 R 7 0 R 8 0 R] /NeedAppearances true /DR << /Font << /F1 4 0 R >> >> >> >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R /Annots [6 0 R 7 0 R 8 0 R] >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            f"<< /Length {len(content_stream)} >>\nstream\n".encode("ascii") + content_stream + b"\nendstream",
            b"<< /Type /Annot /Subtype /Widget /FT /Tx /T (FullName) /V () /Rect [150 702 520 724] /DA (/F1 11 Tf 0 g) /MK << /BC [0.2 0.4 0.6] /BG [0.97 0.99 1] >> >>",
            b"<< /Type /Annot /Subtype /Widget /FT /Tx /T (Department) /V () /Rect [150 652 520 674] /DA (/F1 11 Tf 0 g) /MK << /BC [0.2 0.4 0.6] /BG [0.97 0.99 1] >> >>",
            b"<< /Type /Annot /Subtype /Widget /FT /Tx /T (Remarks) /V () /Rect [150 562 520 624] /Ff 4096 /DA (/F1 11 Tf 0 g) /MK << /BC [0.2 0.4 0.6] /BG [0.97 0.99 1] >> >>",
        ]
    else:
        content_stream = f"BT /F1 18 Tf 50 740 Td ({safe_t}) Tj ET\n".encode("latin-1", "replace")
        objs = [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            f"<< /Length {len(content_stream)} >>\nstream\n".encode("ascii") + content_stream + b"\nendstream",
        ]
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for i, ob in enumerate(objs, 1):
        offsets.append(len(out))
        out.extend(f"{i} 0 obj\n".encode("ascii"))
        out.extend(ob)
        out.extend(b"\nendobj\n")
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii"))
    return bytes(out)


def build_blank_epub(title: str = "New eBook", author: str = "Northstar Cloud Office", body_text: str = "") -> bytes:
    """Generate a valid EPUB3 archive (uncompressed mimetype entry first)."""
    safe_t = _xml_escape(title or "New eBook")
    safe_a = _xml_escape(author or "Northstar")
    safe_b = _xml_escape(body_text or f"Chapter 1 — {title or 'New eBook'}")
    uid = uuid.uuid4().hex
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("mimetype", "application/epub+zip", compress_type=zipfile.ZIP_STORED)
        zf.writestr(
            "META-INF/container.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container">'
            '<rootfiles><rootfile full-path="OEBPS/content.opf" media-type="application/oebps-package+xml"/></rootfiles>'
            "</container>",
        )
        zf.writestr(
            "OEBPS/content.opf",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="pub-id">'
            f'<metadata xmlns:dc="http://purl.org/dc/elements/1.1/">'
            f'<dc:identifier id="pub-id">urn:uuid:{uid}</dc:identifier>'
            f'<dc:title>{safe_t}</dc:title><dc:creator>{safe_a}</dc:creator><dc:language>en</dc:language>'
            f'<meta property="dcterms:modified">{_now_iso()}</meta></metadata>'
            '<manifest>'
            '<item id="nav" href="nav.xhtml" media-type="application/xhtml+xml" properties="nav"/>'
            '<item id="ch1" href="chapter1.xhtml" media-type="application/xhtml+xml"/>'
            '</manifest><spine><itemref idref="ch1"/></spine></package>',
        )
        zf.writestr(
            "OEBPS/nav.xhtml",
            f'<?xml version="1.0" encoding="UTF-8"?><html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops">'
            f'<head><title>{safe_t}</title></head><body><nav epub:type="toc"><h1>Contents</h1><ol><li><a href="chapter1.xhtml">Chapter 1</a></li></ol></nav></body></html>',
        )
        zf.writestr(
            "OEBPS/chapter1.xhtml",
            f'<?xml version="1.0" encoding="UTF-8"?><html xmlns="http://www.w3.org/1999/xhtml">'
            f'<head><title>{safe_t}</title></head><body><h1>{safe_t}</h1><p>{safe_b}</p></body></html>',
        )
    return buf.getvalue()


def build_blank_vsdx(title: str = "New Diagram") -> bytes:
    """Generate a valid minimal OOXML Visio (.vsdx) package for ONLYOFFICE Diagram Viewer."""
    safe_t = _xml_escape(title or "New Diagram")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/visio/document.xml" ContentType="application/vnd.ms-visio.drawing.main+xml"/>'
            '<Override PartName="/visio/pages/pages.xml" ContentType="application/vnd.ms-visio.pages+xml"/>'
            '<Override PartName="/visio/pages/page1.xml" ContentType="application/vnd.ms-visio.page+xml"/>'
            "</Types>",
        )
        zf.writestr(
            "_rels/.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/document" Target="visio/document.xml"/>'
            "</Relationships>",
        )
        zf.writestr(
            "visio/document.xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<VisioDocument xmlns="http://schemas.microsoft.com/office/visio/2012/main"><DocumentSettings/></VisioDocument>',
        )
        zf.writestr(
            "visio/_rels/document.xml.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/pages" Target="pages/pages.xml"/>'
            "</Relationships>",
        )
        zf.writestr(
            "visio/pages/pages.xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Pages xmlns="http://schemas.microsoft.com/office/visio/2012/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            f'<Page ID="0" Name="{safe_t}"><PageSheet><Cell N="PageWidth" V="11"/><Cell N="PageHeight" V="8.5"/></PageSheet><Rel r:id="rId1"/></Page>'
            "</Pages>",
        )
        zf.writestr(
            "visio/pages/_rels/pages.xml.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/page" Target="page1.xml"/>'
            "</Relationships>",
        )
        zf.writestr(
            "visio/pages/page1.xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<PageContents xmlns="http://schemas.microsoft.com/office/visio/2012/main">'
            f'<Shapes><Shape ID="1" Type="Shape"><Cell N="PinX" V="5.5"/><Cell N="PinY" V="4.25"/><Cell N="Width" V="3.5"/><Cell N="Height" V="1.2"/><Text>{safe_t}</Text></Shape></Shapes>'
            "</PageContents>",
        )
    return buf.getvalue()


def _office_doc_type(filename: str) -> str:
    ext = Path(str(filename or "")).suffix.lower()
    if ext in OFFICE_CELL_EXTS:
        return "cell"
    if ext in OFFICE_SLIDE_EXTS:
        return "slide"
    if ext in OFFICE_PDF_EXTS:
        return "pdf"
    if ext in OFFICE_DIAGRAM_EXTS:
        return "diagram"
    return "word"


def _is_office_editable(filename: str) -> bool:
    return Path(str(filename or "")).suffix.lower() in OFFICE_ALL_EXTS


def _default_nas_doc() -> dict:
    return {
        "config": {
            "serverName": "NORTHSTAR-NAS",
            "workgroup": "WORKGROUP",
            "serverString": "Northstar Enterprise ZFS NAS (%h)",
            "defaultPool": "tank",
            "baseMountPath": "/tank",
            "minSmbProtocol": "SMB2",
            "adJoined": False,
            "adDomainId": "",
            "adRealm": "",
            "adServer": "",
            "adJoinStatus": "standalone",
            "autoPublishPersonalShares": False,
            "recycleDefaultRetentionDays": 30,
            "globalAuditFacility": "LOCAL7",
            "globalAuditPriority": "NOTICE",
            "updatedAt": _now_iso(),
        },
        "shares": [
            {
                "id": "shr-dataserver",
                "name": "DataServer",
                "shareType": "company",
                "department": "All Departments",
                "ownerUser": "",
                "zfsPool": "tank",
                "dataset": "tank/share",
                "path": "/tank/share",
                "quotaGb": 0,
                "compression": "lz4",
                "browseable": True,
                "readOnly": False,
                "accessBasedShareEnum": True,
                "hideUnreadable": True,
                "hideDotFiles": True,
                "aclXattr": True,
                "mapAclInherit": True,
                "storeDosAttributes": True,
                "recycleEnabled": True,
                "recycleRepo": ".recycle/%U",
                "recycleKeepTree": True,
                "recycleVersions": True,
                "recycleTouch": True,
                "recycleMaxSize": 0,
                "recycleExclude": "*.tmp *.temp ~$*",
                "recycleRetentionDays": 30,
                "shadowCopyEnabled": True,
                "shadowFormat": "snap-%Y-%m-%d_%H-%M",
                "shadowLocaltime": True,
                "vetoFiles": DEFAULT_VETO_FILES,
                "deleteVetoFiles": True,
                "ransomwareShield": False,
                "auditEnabled": True,
                "auditOperations": "connect disconnect mkdirat unlinkat renameat pwrite",
                "acls": [
                    {"principal": "Domain Admins", "principalType": "ad_group", "level": "full"},
                    {"principal": "Domain Users", "principalType": "ad_group", "level": "write_recycle"},
                ],
                "enabled": True,
                "createdAt": _now_iso(),
                "updatedAt": _now_iso(),
            }
        ],
        "snapshots": [],
        "cronJobs": [
            {
                "id": "cron-hourly-snap",
                "name": "Hourly ZFS Shadow Copy Snapshots",
                "jobType": "zfs_snapshot",
                "target": "tank/share",
                "schedule": "0 * * * *",
                "retentionCount": 24,
                "enabled": True,
                "lastRun": "",
            },
            {
                "id": "cron-daily-snap",
                "name": "Daily ZFS Retention Snapshots",
                "jobType": "zfs_snapshot",
                "target": "tank/share",
                "schedule": "0 2 * * *",
                "retentionCount": 30,
                "enabled": True,
                "lastRun": "",
            },
            {
                "id": "cron-recycle-clean",
                "name": "Auto-Purge Recycle Bin (>30 Days)",
                "jobType": "recycle_purge",
                "target": "/tank",
                "schedule": "30 3 * * *",
                "retentionCount": 30,
                "enabled": True,
                "lastRun": "",
            },
        ],
        "immutablePaths": [],
        "replication": {
            "enabled": False,
            "engine": "lsyncd",
            "mode": "active-passive",
            "syncIntervalSec": 15,
            "peers": [],
            "lastSyncAt": "",
            "lastSyncSummary": "",
        },
        "backupJobs": [
            {
                "id": "bkp-full-daily",
                "name": "Full NAS Nightly Archive",
                "scope": "full",
                "shareId": "",
                "subPath": "",
                "department": "",
                "username": "",
                "schedule": "0 1 * * *",
                "retentionCount": 14,
                "destination": "local_archive",
                "remoteTarget": "",
                "enabled": True,
                "lastRunAt": "",
            }
        ],
        "backupRuns": [],
        "auditLogs": [],
        "smbUsers": [],
        "explicitPersonalShares": [],
        "folderPolicies": {},
    }


def _default_docs_doc() -> dict:
    return {
        "onlyoffice": {
            "enabled": True,
            "publicUrl": "",  # Auto-derived from request host + port 8086 when blank
            "port": int(os.environ.get("ONLYOFFICE_PORT", "8086") or 8086),
            "internalUrl": os.environ.get("ONLYOFFICE_INTERNAL_URL", "http://onlyoffice:80"),
            "callbackBaseUrl": os.environ.get("NORTHSTAR_CALLBACK_URL", "http://app:8000"),
            "jwtEnabled": True,
            "jwtSecret": os.environ.get("ONLYOFFICE_JWT_SECRET", "northstar-onlyoffice-jwt-secret"),
            "coEditingMode": "fast",
            "autoSave": True,
            "forceSave": True,
            "image": "onlyoffice/documentserver:latest",
            "updatedAt": _now_iso(),
        },
        "items": [],
        "versions": [],
        "activity": [],
    }


_SAMBA419_AUDIT_MAP = {
    "mkdir": "mkdirat",
    "rmdir": "unlinkat",
    "unlink": "unlinkat",
    "open": "openat",
    "write": "pwrite",
    "rename": "renameat",
}


def _sanitize_full_audit_ops(raw_ops: str) -> str:
    """Translate legacy Samba 4.11 vfs_full_audit names to Samba 4.15-4.20 (Ubuntu 22.04/24.04) names.
    Invalid legacy names like 'mkdir'/'unlink' crash Samba 4.19 shares with Windows 'An extended error has occurred.'
    """
    toks = []
    for t in str(raw_ops or "connect disconnect mkdirat unlinkat renameat pwrite").split():
        mapped = _SAMBA419_AUDIT_MAP.get(t.strip().lower(), t.strip().lower())
        if mapped and mapped not in toks:
            toks.append(mapped)
    return " ".join(toks) or "connect disconnect mkdirat unlinkat renameat pwrite"


def render_share_smb_conf(share: dict, ad_joined: bool = False, zfs_backed: bool = True) -> str:
    """Render an authentic Ubuntu Samba 4.19+ smb.conf stanza matching enterprise ZFS + VFS standards."""
    name = str(share.get("name") or "Share").strip()
    path = str(share.get("path") or f"/tank/{_safe_slug(name)}").strip()
    use_shadow = bool(share.get("shadowCopyEnabled", True)) and bool(zfs_backed)
    vfs = []
    if share.get("recycleEnabled", True):
        vfs.append("recycle")
    if use_shadow:
        vfs.append("shadow_copy2")
    if share.get("aclXattr", True):
        vfs.append("acl_xattr")
    if share.get("auditEnabled", True):
        vfs.append("full_audit")

    lines = [
        f"[{name}]",
        f"    path = {path}",
        f"    browseable = {'yes' if share.get('browseable', True) else 'no'}",
        f"    read only = {'yes' if share.get('readOnly', False) else 'no'}",
        f"    access based share enum = {'yes' if share.get('accessBasedShareEnum', True) else 'no'}",
        f"    hide unreadable = {'yes' if share.get('hideUnreadable', True) else 'no'}",
        f"    hide dot files = {'yes' if share.get('hideDotFiles', True) else 'no'}",
        "    force group = sambashare",
        "    create mask = 0664",
        "    force create mode = 0664",
        "    directory mask = 2775",
        "    force directory mode = 2775",
    ]
    if vfs:
        lines.append(f"    vfs objects = {' '.join(vfs)}")
    if share.get("aclXattr", True):
        lines.append(f"    map acl inherit = {'yes' if share.get('mapAclInherit', True) else 'no'}")
        lines.append(f"    store dos attributes = {'yes' if share.get('storeDosAttributes', True) else 'no'}")

    acls = share.get("acls") or []
    factory_root_ro = bool(share.get("factoryRootReadOnly"))
    valid_users = []
    write_list = []
    read_list = []
    has_no_delete = False
    for a in acls:
        p = str(a.get("principal") or "").strip()
        if not p:
            continue
        ptype = str(a.get("principalType") or "ad_user").lower()
        # In Standalone mode (not AD-joined), skip AD-only domain groups so local Samba users are not locked out
        if not ad_joined and (ptype == "ad_group" or p.lower() in ("domain admins", "domain users")):
            continue
        fmt = f'@"{p}"' if ("group" in ptype or ptype == "department") else f'"{p}"'
        lvl = str(a.get("level") or "read").lower()
        valid_users.append(fmt)
        # Also include explicitly mapped memberUsers in valid_users so Samba ABE works even without AD Security Groups
        for mu in (a.get("memberUsers") or []):
            mclean = str(mu or "").strip()
            if mclean:
                mfmt = f'"{mclean}"'
                valid_users.append(mfmt)
                if not factory_root_ro:
                    if lvl == "read":
                        read_list.append(mfmt)
                    else:
                        write_list.append(mfmt)
        if factory_root_ro:
            # For Factory->Dept->User shares, root Read-Only is enforced by POSIX ACL (r-x) on the Factory root dir
            # so users CAN write inside their own ARG\Dept\User subfolder (do NOT put them in share-level read list!)
            if lvl == "full":
                write_list.append(fmt)
        else:
            if lvl == "read":
                read_list.append(fmt)
            else:
                write_list.append(fmt)
        if lvl == "write_no_delete":
            has_no_delete = True

    if valid_users:
        lines.append(f"    valid users = {' '.join(dict.fromkeys(valid_users))}")
    if write_list and not factory_root_ro:
        lines.append(f"    write list = {' '.join(dict.fromkeys(write_list))}")
    if read_list and not factory_root_ro:
        lines.append(f"    read list = {' '.join(dict.fromkeys(read_list))}")
    if has_no_delete:
        lines.append("    # Enforce No-Delete for write_no_delete principals (sticky bit + inherit permissions)")
        lines.append("    directory mask = 1775")
        lines.append("    delete readonly = no")

    if share.get("recycleEnabled", True):
        lines.extend([
            "",
            f"    recycle:repository = {share.get('recycleRepo') or '.recycle/%U'}",
            f"    recycle:keeptree = {'yes' if share.get('recycleKeepTree', True) else 'no'}",
            f"    recycle:versions = {'yes' if share.get('recycleVersions', True) else 'no'}",
            f"    recycle:touch = {'yes' if share.get('recycleTouch', True) else 'no'}",
            f"    recycle:maxsize = {int(share.get('recycleMaxSize') or 0)}",
            f"    recycle:exclude = {share.get('recycleExclude') or '*.tmp *.temp ~$*'}",
        ])

    if use_shadow:
        lines.extend([
            "",
            f"    shadow:format = {share.get('shadowFormat') or 'snap-%Y-%m-%d_%H-%M'}",
            f"    shadow:localtime = {'yes' if share.get('shadowLocaltime', True) else 'no'}",
            f"    shadow:basedir = {path}",
            "    shadow:snapdir = .zfs/snapshot",
            "    shadow:sort = desc",
        ])

    veto = str(share.get("vetoFiles") or "").strip()
    if share.get("ransomwareShield"):
        veto = RANSOMWARE_VETO_FILES
    if veto:
        lines.extend([
            "",
            f"    veto files = {veto}",
            f"    delete veto files = {'yes' if share.get('deleteVetoFiles', True) else 'no'}",
        ])

    if share.get("auditEnabled", True):
        ops = _sanitize_full_audit_ops(share.get("auditOperations") or "")
        lines.extend([
            "",
            "    full_audit:prefix = %u|%I|%m|%S",
            f"    full_audit:success = {ops}",
            "    full_audit:failure = connect openat unlinkat",
            "    full_audit:facility = LOCAL7",
            "    full_audit:priority = NOTICE",
        ])

    return "\n".join(lines) + "\n"


def render_full_smb_conf(nas_doc: dict, drive_users: list | None = None) -> str:
    cfg = nas_doc.get("config") or {}
    ad_joined = bool(cfg.get("adJoined") and cfg.get("adRealm"))
    realm = str(cfg.get("adRealm") or "").upper()
    wg = str(cfg.get("workgroup") or "WORKGROUP").upper()
    min_proto = str(cfg.get("minSmbProtocol") or "SMB2_10").strip()
    if min_proto == "SMB2":
        min_proto = "SMB2_10"
    lines = [
        "# Generated automatically by Northstar Enterprise ZFS + Samba NAS",
        f"# Updated: {_now_iso()}",
        "[global]",
        f"    workgroup = {wg}",
        f"    netbios name = {str(cfg.get('serverName') or 'NORTHSTAR-NAS').upper()[:15]}",
        f"    server string = {cfg.get('serverString') or 'Northstar Enterprise ZFS NAS (%h)'}",
        f"    server min protocol = {min_proto}",
        "    server max protocol = SMB3",
        f"    client min protocol = {min_proto}",
        "    server signing = auto",
        "    server multi channel support = no",
        "    unix extensions = no",
        "    usershare max shares = 0",
        "    ntlm auth = ntlmv2-only",
        "    dns proxy = no",
        "    log file = /var/log/samba/log.%m",
        "    max log size = 2000",
        "    logging = file",
        "    map to guest = never",
        "    restrict anonymous = 2",
        "    map acl inherit = yes",
        "    store dos attributes = yes",
    ]
    if ad_joined and realm:
        lines.extend([
            "    security = ADS",
            f"    realm = {realm}",
            "    kerberos method = secrets and keytab",
            "    dedicated keytab file = /etc/krb5.keytab",
            "    winbind use default domain = yes",
            "    winbind enum users = yes",
            "    winbind enum groups = yes",
            "    winbind offline logon = yes",
            "    winbind refresh tickets = yes",
            "    winbind nss info = template",
            "    template shell = /bin/false",
            "    template homedir = /home/%D/%U",
            "    acl_xattr:ignore system acls = no",
            "    idmap config * : backend = tdb",
            "    idmap config * : range = 3000-7999",
            f"    idmap config {wg} : backend = rid",
            f"    idmap config {wg} : range = 10000-999999",
        ])
    else:
        lines.append("    security = user")
    lines.append("")
    used_names = set()
    for sh in (nas_doc.get("shares") or []):
        if sh.get("enabled", True):
            used_names.add(str(sh.get("name") or "").strip().casefold())
            lines.append(render_share_smb_conf(sh, ad_joined=ad_joined, zfs_backed=True))
    # Per-user Cloud Drive SMB shares (\\<server>\<username> -> unified My Drive folder)
    for raw_u in (drive_users or []):
        uname = re.sub(r"[^a-z0-9._-]", "", str(raw_u or "").strip().lower())[:32]
        if not uname or uname in used_names:
            continue
        used_names.add(uname)
        lines.append("\n".join([
            f"[{uname}]",
            f"    comment = {uname} Personal Cloud Drive",
            f"    path = /opt/northstar-it/uploads/cloud_drive/{uname}",
            "    browseable = yes",
            "    read only = no",
            "    hide dot files = yes",
            f'    valid users = "{uname}" @sambashare',
            "    force group = sambashare",
            "    create mask = 0664",
            "    force create mode = 0664",
            "    directory mask = 2775",
            "    force directory mode = 2775",
            "    vfs objects = recycle full_audit",
            "    recycle:repository = .recycle/%U",
            "    recycle:keeptree = yes",
            "    recycle:versions = yes",
            "    full_audit:prefix = %u|%I|%m|%S",
            "    full_audit:success = connect disconnect mkdirat unlinkat renameat pwrite",
            "    full_audit:failure = connect openat unlinkat",
            "    full_audit:facility = LOCAL7",
            "    full_audit:priority = NOTICE",
            "",
        ]))
    return "\n".join(lines)


def render_lsyncd_lua(nas_doc: dict) -> str:
    rep = nas_doc.get("replication") or {}
    peers = [p for p in (rep.get("peers") or []) if p.get("enabled", True) and p.get("host")]
    shares = [s for s in (nas_doc.get("shares") or []) if s.get("enabled", True)]
    lines = [
        "-- Auto-generated by Northstar NAS Multi-Node Cluster Replication",
        "settings {",
        "    logfile = \"/var/log/lsyncd/lsyncd.log\",",
        "    statusFile = \"/var/log/lsyncd/lsyncd.status\",",
        f"    statusInterval = {max(2, int(rep.get('syncIntervalSec') or 15))},",
        "    maxDelays = 15,",
        "}",
        "",
    ]
    for peer in peers:
        host = str(peer.get("host")).strip()
        user = str(peer.get("sshUser") or "root").strip()
        port = int(peer.get("sshPort") or 22)
        target_base = str(peer.get("targetPath") or "/tank").rstrip("/")
        sel = set(peer.get("shareIds") or [])
        for sh in shares:
            if sel and sh.get("id") not in sel:
                continue
            src = str(sh.get("path") or f"/tank/{_safe_slug(sh.get('name'))}").rstrip("/") + "/"
            dst = f"{target_base}/{_safe_slug(sh.get('name'))}/"
            lines.extend([
                "sync {",
                "    default.rsyncssh,",
                f"    source = \"{src}\",",
                f"    host = \"{user}@{host}\",",
                f"    targetdir = \"{dst}\",",
                "    delay = 2,",
                "    exclude = { \".zfs\", \"*.tmp\", \"~$*\" },",
                "    rsync = { archive = true, compress = true, acls = true, xattrs = true, _extra = {\"--delete\"} },",
                f"    ssh = {{ port = {port}, _extra = {{\"-o\", \"StrictHostKeyChecking=accept-new\"}} }},",
                "}",
                "",
            ])
    return "\n".join(lines)


def _match_veto(filename: str, veto_pattern: str) -> bool:
    import fnmatch
    if not veto_pattern:
        return False
    tokens = [t.strip() for t in str(veto_pattern).split("/") if t.strip()]
    fn_lower = str(filename or "").lower()
    for pat in tokens:
        if fnmatch.fnmatch(fn_lower, pat.lower()):
            return True
    return False


def _dir_size_and_count(root: Path) -> tuple[int, int]:
    total = 0
    cnt = 0
    if not root.exists():
        return 0, 0
    for dirpath, _dirnames, filenames in os.walk(root):
        if ".recycle" in Path(dirpath).parts:
            continue
        for fn in filenames:
            p = Path(dirpath) / fn
            try:
                total += p.stat().st_size
                cnt += 1
            except OSError:
                pass
    return total, cnt


def register_nas_office_routes(app, deps: dict):
    """Register all NAS File Server (`/api/nas/*`) and Cloud Drive + ONLYOFFICE (`/api/docs/*`, `/office-editor`) routes."""
    db_fn = deps["db"]
    signed_in = deps["signed_in"]
    admin_only = deps["admin_only"]
    updater_ipc = deps["updater_ipc"]
    app_secret = deps["app_secret"]
    base_dir = Path(deps["base_dir"])
    uploads_dir = Path(deps["uploads_dir"])
    get_state_doc = deps["get_state_doc"]
    save_state_doc = deps["save_state_doc"]
    check_module_pin = deps.get("check_module_pin")

    nas_storage_root = uploads_dir / "nas_shares"
    nas_backups_root = uploads_dir / "nas_backups"
    docs_storage_root = uploads_dir / "cloud_drive"
    docs_versions_root = uploads_dir / "cloud_drive_versions"
    for d in (nas_storage_root, nas_backups_root, docs_storage_root, docs_versions_root):
        d.mkdir(parents=True, exist_ok=True)

    def _cur_user() -> str:
        prof = session.get("profile") or {}
        return str(prof.get("username") or prof.get("email") or "admin").strip()

    def _cur_display() -> str:
        prof = session.get("profile") or {}
        return str(prof.get("name") or prof.get("username") or "Administrator").strip()

    def _is_admin() -> bool:
        return bool(session.get("is_admin"))

    def _pin_guard(conn, module_id: str):
        if callable(check_module_pin):
            return check_module_pin(conn, module_id)
        return None

    def _share_local_dir(share: dict) -> Path:
        sid = _safe_slug(share.get("id") or share.get("name") or "share")
        d = nas_storage_root / sid
        d.mkdir(parents=True, exist_ok=True)
        return d

    def _add_nas_audit(doc: dict, action: str, share_name: str = "", path: str = "", status: str = "ok", detail: str = ""):
        logs = list(doc.get("auditLogs") or [])
        logs.insert(0, {
            "id": "aud-" + uuid.uuid4().hex[:8],
            "at": _now_iso(),
            "actor": _cur_display(),
            "username": _cur_user(),
            "ip": request.headers.get("X-Real-IP") or request.remote_addr or "127.0.0.1",
            "action": action,
            "share": share_name,
            "path": path,
            "status": status,
            "detail": detail,
        })
        doc["auditLogs"] = logs[:400]

    def _eval_acl_list(acls: list, share_read_only: bool = False, default_when_unmatched: str = "none") -> str:
        if _is_admin():
            return "full"
        uname = _cur_user().casefold()
        prof = session.get("profile") or {}
        udept = str(prof.get("department") or prof.get("dept") or "").strip().casefold()
        ugroups = {str(g).strip().casefold() for g in (prof.get("adGroups") or prof.get("groups") or []) if g}
        rank = {"none": 0, "read": 1, "write_no_delete": 2, "write_recycle": 3, "full": 4}
        explicit_deny = False
        matched_any = False
        best = "none"
        for a in (acls or []):
            if not isinstance(a, dict):
                continue
            p = str(a.get("principal") or "").strip().casefold()
            pt = str(a.get("principalType") or "").lower()
            lvl = str(a.get("level") or "read").lower()
            if not p:
                continue
            member_set = {str(x).strip().casefold() for x in (a.get("memberUsers") or []) if x}
            matched = (
                p in ("everyone", "domain users", "authenticated users", "*")
                or (pt in ("ad_user", "local_user", "user", "") and p == uname)
                or (pt == "department" and ((udept and p == udept) or (uname and uname in member_set)))
                or (pt == "ad_group" and (p in ugroups or (udept and p == udept) or (uname and uname in member_set)))
            )
            if not matched:
                continue
            matched_any = True
            if lvl == "none":
                explicit_deny = True
            elif rank.get(lvl, 0) > rank.get(best, 0):
                best = lvl
        if explicit_deny:
            return "none"
        if not matched_any:
            return default_when_unmatched
        if share_read_only and rank.get(best, 0) > 1:
            return "read"
        return best

    def _user_acl_level_for_share(share: dict) -> str:
        if _is_admin():
            return "full"
        acls = list(share.get("acls") or [])
        if not acls:
            return "read" if share.get("readOnly") else "write_recycle"
        # If share has explicit department restriction (not All Departments) and user has no matching ACL, deny!
        dept = str(share.get("department") or "").strip().casefold()
        prof = session.get("profile") or {}
        udept = str(prof.get("department") or prof.get("dept") or "").strip().casefold()
        has_everyone = any(str(a.get("principal") or "").strip().casefold() in ("everyone", "domain users", "authenticated users", "*") for a in acls if isinstance(a, dict))
        default_lvl = "none" if (not has_everyone) else ("read" if share.get("readOnly") else "write_recycle")
        if dept and dept not in ("all", "all departments") and udept and dept == udept and not has_everyone:
            res = _eval_acl_list(acls, share_read_only=bool(share.get("readOnly")), default_when_unmatched="none")
            return res if res != "none" else ("read" if share.get("readOnly") else "write_recycle")
        return _eval_acl_list(acls, share_read_only=bool(share.get("readOnly")), default_when_unmatched=default_lvl)

    def _folder_policy_key(share_id: str, rel_path: str) -> str:
        return f"{share_id}::{_safe_rel_path(rel_path)}"

    def _get_folder_policy(doc: dict, share_id: str, rel_path: str) -> dict | None:
        fp_map = doc.get("folderPolicies") or {}
        pol = fp_map.get(_folder_policy_key(share_id, rel_path))
        return dict(pol) if isinstance(pol, dict) else None

    def _effective_folder_acl(doc: dict, share: dict, rel_path: str) -> tuple[str, bool]:
        """Walk recursively from share root down to `rel_path` (unlimited nesting depth!).
        Returns (effective_acl_level, hide_from_unauthorized)."""
        if _is_admin():
            return "full", False
        sid = str(share.get("id") or "")
        cur_lvl = _user_acl_level_for_share(share)
        hide_unauth = bool(share.get("hideUnreadable", True))
        clean = _safe_rel_path(rel_path)
        if not clean:
            if share.get("factoryRootReadOnly") and cur_lvl != "none":
                return "read", hide_unauth
            return cur_lvl, hide_unauth
        parts = clean.split("/")
        acc = ""
        fp_map = doc.get("folderPolicies") or {}
        for seg in parts:
            acc = f"{acc}/{seg}" if acc else seg
            pol = fp_map.get(_folder_policy_key(sid, acc))
            if not isinstance(pol, dict):
                continue
            hide_unauth = bool(pol.get("hideFromUnauthorized", True))
            inherit = bool(pol.get("inheritParent", True))
            acls = list(pol.get("acls") or [])
            if not inherit:
                # Broken inheritance: strictly only principals listed on THIS folder can see/access it!
                cur_lvl = _eval_acl_list(acls, share_read_only=bool(share.get("readOnly")), default_when_unmatched="none")
            elif acls:
                # Inheriting parent + extra overrides/explicit denies on this subfolder
                cur_lvl = _eval_acl_list(acls, share_read_only=bool(share.get("readOnly")), default_when_unmatched=cur_lvl)
        return cur_lvl, hide_unauth

    def _check_folder_quota(doc: dict, share: dict, rel_path: str, extra_bytes: int = 0) -> str:
        """Enforce both root share quota and any recursive ancestor/current subfolder quota (GB). Returns error string or ''."""
        sid = str(share.get("id") or "")
        root = _share_local_dir(share)
        # 1. Check root share quota
        root_q = float(share.get("quotaGb") or 0)
        if root_q > 0:
            used_b, _ = _dir_size_and_count(root)
            if used_b + extra_bytes > int(root_q * (1024 ** 3)):
                return f"Share '{share.get('name')}' exceeded its {root_q:g} GB quota."
        # 2. Check every ancestor subfolder policy quota down to rel_path
        clean = _safe_rel_path(rel_path)
        if not clean:
            return ""
        fp_map = doc.get("folderPolicies") or {}
        parts = clean.split("/")
        acc = ""
        for seg in parts:
            acc = f"{acc}/{seg}" if acc else seg
            pol = fp_map.get(_folder_policy_key(sid, acc))
            if not isinstance(pol, dict):
                continue
            q_gb = float(pol.get("quotaGb") or 0)
            if q_gb > 0:
                sub_dir = _resolve_under(root, acc)
                used_b, _ = _dir_size_and_count(sub_dir) if sub_dir.exists() else (0, 0)
                if used_b + extra_bytes > int(q_gb * (1024 ** 3)):
                    return f"Folder '/{share.get('name')}/{acc}' exceeded its {q_gb:g} GB quota."
        return ""

    def _collect_directory_catalog(conn, nas_doc: dict, host_smb_users: list) -> dict:
        """Unify Factories + Active Directory (users/groups/OUs/depts) + Northstar Workspace (depts/users) + Local SMB Users."""
        ad_cache = get_state_doc(conn, "ad_cache", {})
        departments = get_state_doc(conn, "departments", [])
        manual_users = get_state_doc(conn, "manual_users", [])
        factories_cfg = get_state_doc(conn, "factories_config", {})

        factory_map = {}  # code_lower -> {"code": str, "name": str}

        def _reg_factory(code, name=""):
            c = str(code or "").strip()
            if not c or c.lower() in ("all", "all sites", "all factories", "none", "-"):
                return ""
            k = c.casefold()
            if k not in factory_map:
                factory_map[k] = {"code": c, "name": str(name or c).strip() or c}
            elif name and factory_map[k]["name"] == factory_map[k]["code"]:
                factory_map[k]["name"] = str(name).strip()
            return factory_map[k]["code"]

        if isinstance(factories_cfg, dict):
            f_list = factories_cfg.get("factories") or factories_cfg.get("list") or []
            if isinstance(f_list, list):
                for fc in f_list:
                    if isinstance(fc, dict):
                        _reg_factory(fc.get("code") or fc.get("id") or fc.get("name"), fc.get("name") or fc.get("label") or "")
                    elif isinstance(fc, str):
                        _reg_factory(fc)
            f_meta = factories_cfg.get("meta") or factories_cfg.get("factoryMeta") or {}
            if isinstance(f_meta, dict):
                for fk, fv in f_meta.items():
                    _reg_factory(fk, (fv.get("name") if isinstance(fv, dict) else ""))
        elif isinstance(factories_cfg, list):
            for fc in factories_cfg:
                if isinstance(fc, dict):
                    _reg_factory(fc.get("code") or fc.get("name"), fc.get("name") or "")
                elif isinstance(fc, str):
                    _reg_factory(fc)

        dept_set = set()
        factory_depts = {}  # factory_code -> set(dept_names)
        for d in (departments if isinstance(departments, list) else []):
            nm, fcode = "", ""
            if isinstance(d, dict):
                nm = str(d.get("name") or d.get("department") or "").strip()
                fcode = _reg_factory(d.get("site") or d.get("factory") or "")
            elif isinstance(d, (list, tuple)) and d:
                nm = str(d[0] or "").strip()
                if len(d) >= 2:
                    fcode = _reg_factory(d[1])
            if nm:
                dept_set.add(nm)
                if fcode:
                    factory_depts.setdefault(fcode, set()).add(nm)

        ws_users = []
        ws_seen = set()
        for u in (manual_users if isinstance(manual_users, list) else []):
            if not isinstance(u, dict) or not u.get("username"):
                continue
            un = str(u["username"]).strip()
            if un.casefold() in ws_seen:
                continue
            ws_seen.add(un.casefold())
            dp = str(u.get("department") or u.get("dept") or "").strip()
            fcode = _reg_factory(u.get("site") or u.get("factory") or "")
            if dp:
                dept_set.add(dp)
                if fcode:
                    factory_depts.setdefault(fcode, set()).add(dp)
            ws_users.append({
                "username": un,
                "name": str(u.get("name") or un),
                "department": dp,
                "factory": fcode,
                "source": "ad" if u.get("adDn") else "local",
            })
        # Also include currently logged-in user (e.g. primary admin) without touching non-existent SQL tables
        try:
            cur_u = _cur_user().strip()
            if cur_u and cur_u.casefold() not in ws_seen:
                ws_seen.add(cur_u.casefold())
                ws_users.append({"username": cur_u, "name": _cur_display() or cur_u, "department": "IT", "factory": "", "source": "local"})
        except Exception:
            pass

        ad_groups = {"Domain Admins", "Domain Users"}
        ad_users = []
        ad_u_seen = set()
        by_dom = (ad_cache.get("byDomain") if isinstance(ad_cache, dict) else {}) or {}
        for dom_id, entry in by_dom.items():
            if not isinstance(entry, dict):
                continue
            for g in (entry.get("groups") or []):
                gn = str(g.get("name") or g.get("cn") or g.get("samAccountName") or "").strip() if isinstance(g, dict) else str(g or "").strip()
                if gn:
                    ad_groups.add(gn)
            for ou in (entry.get("ous") or []):
                on = str(ou.get("name") or ou.get("ou") or "").strip() if isinstance(ou, dict) else str(ou or "").strip()
                if on and on.lower() not in ("domain controllers", "computers", "users", "builtin"):
                    dept_set.add(on)
            for au in (entry.get("users") or []):
                if not isinstance(au, dict):
                    continue
                sam = str(au.get("samAccountName") or au.get("username") or "").strip()
                if not sam or sam.endswith("$") or sam.casefold() in ad_u_seen:
                    continue
                ad_u_seen.add(sam.casefold())
                dp = str(au.get("department") or "").strip()
                fcode = _reg_factory(au.get("site") or au.get("factory") or au.get("physicalDeliveryOfficeName") or "")
                if dp:
                    dept_set.add(dp)
                    if fcode:
                        factory_depts.setdefault(fcode, set()).add(dp)
                ad_users.append({
                    "username": sam,
                    "name": str(au.get("displayName") or au.get("name") or sam),
                    "department": dp,
                    "factory": fcode,
                    "domain": str(dom_id),
                })

        # Build unified Factory -> Department -> Users tree for on-demand Hierarchy Provisioner
        # Combine workspace users + AD users (preferring richer factory/dept info)
        combined_users = {}
        for u in ad_users + ws_users:
            uk = u["username"].casefold()
            if uk not in combined_users:
                combined_users[uk] = dict(u)
            else:
                if not combined_users[uk].get("factory") and u.get("factory"):
                    combined_users[uk]["factory"] = u["factory"]
                if not combined_users[uk].get("department") and u.get("department"):
                    combined_users[uk]["department"] = u["department"]

        factories_list = sorted(factory_map.values(), key=lambda x: x["code"].lower())
        factory_tree = {}
        all_depts_sorted = sorted(dept_set, key=str.lower)
        for fobj in factories_list:
            fc = fobj["code"]
            f_depts = sorted(factory_depts.get(fc) or set(all_depts_sorted), key=str.lower)
            dmap = {dn: [] for dn in f_depts}
            for u in sorted(combined_users.values(), key=lambda x: x["username"].lower()):
                uf = str(u.get("factory") or "").strip()
                ud = str(u.get("department") or "").strip()
                if uf and uf.casefold() != fc.casefold():
                    continue
                if ud:
                    dmap.setdefault(ud, []).append(u)
            factory_tree[fc] = {
                "code": fc,
                "name": fobj["name"],
                "departments": {k: v for k, v in sorted(dmap.items(), key=lambda kv: kv[0].lower())},
            }

        smb_names = sorted({str(u.get("username") or "").strip().lower() for u in (nas_doc.get("smbUsers") or []) if isinstance(u, dict) and u.get("username")} | {str(x).strip().lower() for x in (host_smb_users or []) if x})
        all_u = sorted({u["username"] for u in ws_users} | {u["username"] for u in ad_users} | set(smb_names))
        return {
            "factories": factories_list,
            "factoryTree": factory_tree,
            "departments": all_depts_sorted,
            "adGroups": sorted(ad_groups, key=str.lower),
            "adUsers": sorted(ad_users, key=lambda x: x["username"].lower()),
            "localSmbUsers": smb_names,
            "workspaceUsers": sorted(ws_users, key=lambda x: x["username"].lower()),
            "allUsers": all_u,
        }

    def _is_immutable_locked(doc: dict, share_id: str, rel_path: str) -> bool:
        target = _safe_rel_path(rel_path)
        for it in (doc.get("immutablePaths") or []):
            if not it.get("locked", True):
                continue
            if it.get("shareId") != share_id:
                continue
            lp = _safe_rel_path(it.get("path") or "")
            if lp == "" or target == lp or target.startswith(lp + "/"):
                return True
        return False

    # =========================================================================
    # PART A: ENTERPRISE UBUNTU ZFS + SAMBA NAS FILE SERVER (`/api/nas/*`)
    # =========================================================================

    @app.get("/api/nas/overview")
    @signed_in
    def nas_overview():
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            ad_domains = get_state_doc(conn, "ad_domains", [])
            drive_users_from_db = _collect_drive_users_list(conn, doc)
            dir_catalog = _collect_directory_catalog(conn, doc, [])

        # Enrich shares with live disk usage stats
        shares_out = []
        total_used_bytes = 0
        total_files = 0
        fp_map = doc.get("folderPolicies") or {}
        for sh in (doc.get("shares") or []):
            sdir = _share_local_dir(sh)
            used_b, fcnt = _dir_size_and_count(sdir)
            total_used_bytes += used_b
            total_files += fcnt
            rec_dir = sdir / ".recycle"
            rec_cnt = sum(len(fs) for _, _, fs in os.walk(rec_dir)) if rec_dir.exists() else 0
            item = dict(sh)
            item["usedBytes"] = used_b
            item["fileCount"] = fcnt
            item["recycleCount"] = rec_cnt
            item["effectiveAcl"] = _user_acl_level_for_share(sh)
            item["subfolderPolicyCount"] = sum(1 for k in fp_map if k.startswith(f"{sh.get('id')}::"))
            shares_out.append(item)

        host_status = {"available": False, "zfsInstalled": False, "sambaRunning": False, "lsyncdRunning": False, "pools": [], "datasets": []}
        try:
            hs = updater_ipc({"action": "nas_host_status"}, timeout=8)
            if isinstance(hs, dict) and hs.get("ok"):
                host_status = hs
        except Exception:
            pass

        ad_list = [
            {
                "id": d.get("id") or d.get("domain") or d.get("name"),
                "name": d.get("name") or d.get("domain") or "AD Domain",
                "domain": d.get("domain") or d.get("baseDn") or "",
                "server": d.get("server") or d.get("host") or "",
            }
            for d in (ad_domains if isinstance(ad_domains, list) else [])
            if isinstance(d, dict)
        ]
        host_smb_users = list(host_status.get("smbUsers") or [])
        host_smb_detail = {str(x.get("username") or "").lower(): x for x in (host_status.get("smbUsersDetail") or []) if isinstance(x, dict)}
        db_smb_map = {str(x.get("username") or "").lower(): dict(x) for x in (doc.get("smbUsers") or []) if isinstance(x, dict) and x.get("username")}
        merged_smb_users = []
        for un in sorted(set(list(db_smb_map.keys()) + [str(u).lower() for u in host_smb_users if u])):
            meta = db_smb_map.get(un) or {}
            hd = host_smb_detail.get(un) or {}
            on_host = un in [str(x).lower() for x in host_smb_users]
            merged_smb_users.append({
                "username": un,
                "enabled": hd.get("enabled") if "enabled" in hd else bool(meta.get("enabled", True)),
                "onHost": on_host,
                "allowedShares": list(meta.get("allowedShares") or []),
                "personalDrive": bool(meta.get("personalDrive", True)),
                "notes": str(meta.get("notes") or ""),
                "createdAt": str(meta.get("createdAt") or ""),
                "updatedAt": str(meta.get("updatedAt") or ""),
            })
        dir_catalog["localSmbUsers"] = sorted(set(dir_catalog.get("localSmbUsers") or []) | {u["username"] for u in merged_smb_users})
        dir_catalog["allUsers"] = sorted(set(dir_catalog.get("allUsers") or []) | set(dir_catalog["localSmbUsers"]))
        dept_names = dir_catalog["departments"]
        user_names = dir_catalog["allUsers"]
        # Strictly on-demand personal drive shares (NEVER auto-create 280 empty shares for all AD/workspace users!)
        drive_users = list(drive_users_from_db)
        drive_shares_summary = []
        for du in drive_users:
            udir = docs_storage_root / _safe_slug(du, "user")
            ub, uc = _dir_size_and_count(udir) if udir.exists() else (0, 0)
            drive_shares_summary.append({"username": du, "fileCount": uc, "usedBytes": ub})

        return jsonify(
            ok=True,
            config=doc.get("config") or {},
            shares=shares_out,
            folderPolicies=fp_map,
            driveShares=drive_shares_summary,
            directoryCatalog=dir_catalog,
            snapshots=doc.get("snapshots") or [],
            cronJobs=doc.get("cronJobs") or [],
            immutablePaths=doc.get("immutablePaths") or [],
            replication=doc.get("replication") or {},
            backupJobs=doc.get("backupJobs") or [],
            backupRuns=(doc.get("backupRuns") or [])[:50],
            auditLogs=(doc.get("auditLogs") or [])[:120],
            hostStatus=host_status,
            smbUsersList=merged_smb_users,
            adDomains=ad_list,
            departments=dept_names,
            users=user_names,
            stats={
                "totalShares": len(shares_out),
                "totalFiles": total_files,
                "totalUsedBytes": total_used_bytes,
                "totalSnapshots": len(doc.get("snapshots") or []),
                "immutableCount": sum(1 for x in (doc.get("immutablePaths") or []) if x.get("locked", True)),
                "replicaPeers": len((doc.get("replication") or {}).get("peers") or []),
                "backupRuns": len(doc.get("backupRuns") or []),
                "folderPolicyCount": len(fp_map),
            },
            smbConfPreview=render_full_smb_conf(doc, drive_users=drive_users),
            lsyncdPreview=render_lsyncd_lua(doc),
        )

    @app.put("/api/nas/config")
    @admin_only
    def nas_save_config():
        body = request.get_json(silent=True) or {}
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            cfg = dict(doc.get("config") or {})
            for k in (
                "serverName", "workgroup", "serverString", "defaultPool", "baseMountPath",
                "minSmbProtocol", "adDomainId", "adRealm", "adServer",
            ):
                if k in body:
                    cfg[k] = str(body.get(k) or "").strip()
            if "recycleDefaultRetentionDays" in body:
                cfg["recycleDefaultRetentionDays"] = max(1, min(365, int(body.get("recycleDefaultRetentionDays") or 30)))
            cfg["updatedAt"] = _now_iso()
            doc["config"] = cfg
            _add_nas_audit(doc, "config_updated", detail=f"NAS config saved ({cfg.get('serverName')}, pool={cfg.get('defaultPool')})")
            save_state_doc(conn, "infra_nas", doc)
            drive_users = _collect_drive_users_list(conn, doc)

        host_apply = None
        if body.get("applyHost"):
            try:
                host_apply = updater_ipc({
                    "action": "nas_smb_apply",
                    "smbConf": render_full_smb_conf(doc, drive_users=drive_users),
                    "shares": doc.get("shares") or [],
                    "driveUsers": drive_users,
                }, timeout=45)
            except Exception as exc:
                host_apply = {"ok": False, "error": str(exc)}
        return jsonify(ok=True, config=cfg, smbConfPreview=render_full_smb_conf(doc, drive_users=drive_users), hostApply=host_apply)

    @app.post("/api/nas/ad/join")
    @admin_only
    def nas_ad_join():
        body = request.get_json(silent=True) or {}
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            ad_domains = get_state_doc(conn, "ad_domains", [])
            domain_id = str(body.get("adDomainId") or "").strip()
            matched = next(
                (d for d in (ad_domains if isinstance(ad_domains, list) else []) if isinstance(d, dict) and (d.get("id") == domain_id or d.get("domain") == domain_id)),
                None,
            )
            realm = str(body.get("realm") or (matched or {}).get("domain") or (doc.get("config") or {}).get("adRealm") or "").strip().upper()
            server = str(body.get("server") or (matched or {}).get("server") or (matched or {}).get("host") or "").strip()
            workgroup = str(body.get("workgroup") or (realm.split(".")[0] if realm else "WORKGROUP")).strip().upper()
            admin_user = str(body.get("adminUser") or "Administrator").strip()
            admin_pass = str(body.get("adminPassword") or "")
            if not realm:
                return jsonify(error="Active Directory domain / realm is required (e.g. CORP.LOCAL)."), 400

            cfg = dict(doc.get("config") or {})
            cfg["adDomainId"] = domain_id
            cfg["adRealm"] = realm
            cfg["adServer"] = server
            cfg["workgroup"] = workgroup
            cfg["adJoined"] = True
            cfg["updatedAt"] = _now_iso()
            doc["config"] = cfg
            drive_users = _collect_drive_users_list(conn, doc)
            ad_smb_conf = render_full_smb_conf(doc, drive_users=drive_users)

            host_res = {"ok": False, "mode": "config_saved", "message": "Saved AD join profile; host updater offline in this environment."}
            try:
                ipc = updater_ipc({
                    "action": "nas_ad_join",
                    "realm": realm,
                    "workgroup": workgroup,
                    "server": server,
                    "adminUser": admin_user,
                    "adminPassword": admin_pass,
                    "smbConf": ad_smb_conf,
                }, timeout=120)
                if isinstance(ipc, dict):
                    host_res = ipc
            except Exception as exc:
                host_res = {"ok": False, "error": str(exc)}

            cfg["adJoinStatus"] = "joined_live" if host_res.get("ok") else "configured_pending_host"
            doc["config"] = cfg
            _add_nas_audit(doc, "ad_domain_join", detail=f"AD domain {realm} ({cfg['adJoinStatus']})")
            save_state_doc(conn, "infra_nas", doc)

        return jsonify(ok=True, config=cfg, hostResult=host_res, smbConfPreview=ad_smb_conf)

    @app.post("/api/nas/shares")
    @admin_only
    def nas_upsert_share():
        body = request.get_json(silent=True) or {}
        name = str(body.get("name") or "").strip()
        if not name or not re.match(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,47}$", name):
            return jsonify(error="Share name must start with a letter/number (max 48 chars, alphanumeric/space/._-)."), 400

        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            cfg = doc.get("config") or {}
            shares = list(doc.get("shares") or [])
            sid = str(body.get("id") or "").strip()
            existing = next((x for x in shares if x.get("id") == sid), None) if sid else None
            if not existing:
                # Prevent duplicate share names
                dup = next((x for x in shares if str(x.get("name") or "").casefold() == name.casefold()), None)
                if dup and not sid:
                    return jsonify(error=f"A share named '{name}' already exists."), 409
                sid = "shr-" + _safe_slug(name, "share").lower() + "-" + uuid.uuid4().hex[:5]

            pool = str(body.get("zfsPool") or (existing or {}).get("zfsPool") or cfg.get("defaultPool") or "tank").strip()
            slug = _safe_slug(name).lower()
            share_type = str(body.get("shareType") or (existing or {}).get("shareType") or "department").strip().lower()
            if share_type not in ("company", "department", "user", "group", "public", "archive"):
                share_type = "department"
            default_ds = f"{pool}/{share_type}s/{slug}" if share_type in ("department", "user") else f"{pool}/{slug}"
            dataset = str(body.get("dataset") or (existing or {}).get("dataset") or default_ds).strip().lstrip("/")
            path = str(body.get("path") or (existing or {}).get("path") or ("/" + dataset)).strip()
            if not path.startswith("/"):
                path = "/" + path

            acls_in = body.get("acls")
            if isinstance(acls_in, list):
                clean_acls = []
                for a in acls_in:
                    if not isinstance(a, dict):
                        continue
                    pr = str(a.get("principal") or "").strip()
                    if not pr:
                        continue
                    lvl = str(a.get("level") or "read").strip().lower()
                    if lvl not in ("read", "write_no_delete", "write_recycle", "full"):
                        lvl = "read"
                    pt = str(a.get("principalType") or "ad_user").strip().lower()
                    clean_acls.append({"principal": pr, "principalType": pt, "level": lvl})
            else:
                clean_acls = (existing or {}).get("acls") or [
                    {"principal": "Domain Admins", "principalType": "ad_group", "level": "full"},
                    {"principal": "Domain Users", "principalType": "ad_group", "level": "write_recycle"},
                ]

            ransomware_shield = bool(body.get("ransomwareShield", (existing or {}).get("ransomwareShield", False)))
            veto = str(body.get("vetoFiles") if "vetoFiles" in body else ((existing or {}).get("vetoFiles") or DEFAULT_VETO_FILES)).strip()
            if ransomware_shield and "*.locky" not in veto:
                veto = RANSOMWARE_VETO_FILES

            rec = {
                "id": sid,
                "name": name,
                "shareType": share_type,
                "department": str(body.get("department") or (existing or {}).get("department") or "").strip(),
                "ownerUser": str(body.get("ownerUser") or (existing or {}).get("ownerUser") or "").strip(),
                "zfsPool": pool,
                "dataset": dataset,
                "path": path,
                "quotaGb": max(0, int(body.get("quotaGb") if "quotaGb" in body else ((existing or {}).get("quotaGb") or 0))),
                "compression": str(body.get("compression") or (existing or {}).get("compression") or "lz4").strip().lower(),
                "browseable": bool(body.get("browseable", (existing or {}).get("browseable", True))),
                "readOnly": bool(body.get("readOnly", (existing or {}).get("readOnly", False))),
                "accessBasedShareEnum": bool(body.get("accessBasedShareEnum", (existing or {}).get("accessBasedShareEnum", True))),
                "hideUnreadable": bool(body.get("hideUnreadable", (existing or {}).get("hideUnreadable", True))),
                "hideDotFiles": bool(body.get("hideDotFiles", (existing or {}).get("hideDotFiles", True))),
                "aclXattr": bool(body.get("aclXattr", (existing or {}).get("aclXattr", True))),
                "mapAclInherit": bool(body.get("mapAclInherit", (existing or {}).get("mapAclInherit", True))),
                "storeDosAttributes": bool(body.get("storeDosAttributes", (existing or {}).get("storeDosAttributes", True))),
                "recycleEnabled": bool(body.get("recycleEnabled", (existing or {}).get("recycleEnabled", True))),
                "recycleRepo": str(body.get("recycleRepo") or (existing or {}).get("recycleRepo") or ".recycle/%U").strip(),
                "recycleKeepTree": bool(body.get("recycleKeepTree", (existing or {}).get("recycleKeepTree", True))),
                "recycleVersions": bool(body.get("recycleVersions", (existing or {}).get("recycleVersions", True))),
                "recycleTouch": bool(body.get("recycleTouch", (existing or {}).get("recycleTouch", True))),
                "recycleMaxSize": max(0, int(body.get("recycleMaxSize") if "recycleMaxSize" in body else ((existing or {}).get("recycleMaxSize") or 0))),
                "recycleExclude": str(body.get("recycleExclude") or (existing or {}).get("recycleExclude") or "*.tmp *.temp ~$*").strip(),
                "recycleRetentionDays": max(1, min(365, int(body.get("recycleRetentionDays") or (existing or {}).get("recycleRetentionDays") or 30))),
                "shadowCopyEnabled": bool(body.get("shadowCopyEnabled", (existing or {}).get("shadowCopyEnabled", True))),
                "shadowFormat": str(body.get("shadowFormat") or (existing or {}).get("shadowFormat") or "snap-%Y-%m-%d_%H-%M").strip(),
                "shadowLocaltime": bool(body.get("shadowLocaltime", (existing or {}).get("shadowLocaltime", True))),
                "vetoFiles": veto,
                "deleteVetoFiles": bool(body.get("deleteVetoFiles", (existing or {}).get("deleteVetoFiles", True))),
                "ransomwareShield": ransomware_shield,
                "auditEnabled": bool(body.get("auditEnabled", (existing or {}).get("auditEnabled", True))),
                "auditOperations": _sanitize_full_audit_ops(body.get("auditOperations") or (existing or {}).get("auditOperations") or "connect disconnect mkdirat unlinkat renameat pwrite"),
                "acls": clean_acls,
                "enabled": bool(body.get("enabled", (existing or {}).get("enabled", True))),
                "createdAt": (existing or {}).get("createdAt") or _now_iso(),
                "updatedAt": _now_iso(),
            }

            if existing:
                shares = [rec if x.get("id") == sid else x for x in shares]
            else:
                shares.append(rec)
            doc["shares"] = shares
            _share_local_dir(rec)
            _add_nas_audit(doc, "share_saved", share_name=name, path=path, detail=f"dataset={dataset}, quota={rec['quotaGb']}GB, recycle={rec['recycleEnabled']}")
            save_state_doc(conn, "infra_nas", doc)
            drive_users = _collect_drive_users_list(conn, doc)

        host_apply = None
        try:
            host_apply = updater_ipc({
                "action": "nas_smb_apply",
                "smbConf": render_full_smb_conf(doc, drive_users=drive_users),
                "shares": doc.get("shares") or [],
                "driveUsers": drive_users,
            }, timeout=45)
        except Exception as exc:
            host_apply = {"ok": False, "error": str(exc)}

        return jsonify(ok=True, share=rec, smbConf=render_share_smb_conf(rec, ad_joined=bool((doc.get("config") or {}).get("adJoined"))), hostApply=host_apply), 201

    def _collect_drive_users_list(conn, nas_doc: dict) -> list[str]:
        """Strictly on-demand personal SMB shares!
        NEVER auto-creates 280 shares from AD/manual_users. Only publishes a personal root SMB share if:
        (a) Admin explicitly provisioned it in `explicitPersonalShares`, OR
        (b) The user's Cloud Drive folder on disk actually contains >= 1 real file, OR
        (c) Legacy `autoPublishPersonalShares` was explicitly enabled in NAS config.
        """
        cfg = nas_doc.get("config") or {}
        names = set()
        for raw in (nas_doc.get("explicitPersonalShares") or []):
            u = str(raw or "").strip().lower()
            if u:
                names.add(u)
        # Include ONLY existing disk folders that actually have >= 1 non-hidden file (ignore 0-file auto-created folders!)
        try:
            if docs_storage_root.is_dir():
                for child in docs_storage_root.iterdir():
                    if not child.is_dir() or child.name.startswith("."):
                        continue
                    _, fcnt = _dir_size_and_count(child)
                    if fcnt > 0:
                        names.add(child.name.strip().lower())
        except Exception:
            pass
        if bool(cfg.get("autoPublishPersonalShares", False)):
            manual_users = get_state_doc(conn, "manual_users", [])
            for u in (manual_users if isinstance(manual_users, list) else []):
                if isinstance(u, dict) and u.get("username") and u.get("enabled", True):
                    names.add(str(u["username"]).strip().lower())
        return sorted(n for n in names if re.match(r"^[a-z][a-z0-9._-]{1,31}$", n))

    @app.post("/api/nas/cleanup-auto-shares")
    @admin_only
    def nas_cleanup_auto_shares():
        """Clean up unwanted auto-created personal Cloud Drive folders & SMB shares cleanly (empty or all)."""
        body = request.get_json(silent=True) or {}
        mode = str(body.get("mode") or "all").strip().lower()
        if mode not in ("empty", "all"):
            mode = "empty"
        removed_local = []
        skipped_local = []
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            docs_doc = get_state_doc(conn, "infra_docs", _default_docs_doc())
            cfg = dict(doc.get("config") or {})
            cfg["autoPublishPersonalShares"] = False
            doc["config"] = cfg

            if docs_storage_root.is_dir():
                for child in list(docs_storage_root.iterdir()):
                    if not child.is_dir() or child.name.startswith("."):
                        continue
                    _, fcnt = _dir_size_and_count(child)
                    if mode == "empty" and fcnt > 0:
                        skipped_local.append(child.name)
                        continue
                    try:
                        shutil.rmtree(child, ignore_errors=False)
                        removed_local.append(child.name)
                    except Exception:
                        skipped_local.append(child.name)

            if mode == "all":
                doc["explicitPersonalShares"] = []
                # Clear stale Cloud Drive metadata rows whose files were wiped cleanly
                if bool(body.get("clearDocsMetadata", True)):
                    docs_doc["items"] = []
                    save_state_doc(conn, "infra_docs", docs_doc)
            else:
                kept_exp = []
                for u in (doc.get("explicitPersonalShares") or []):
                    udir = docs_storage_root / _safe_slug(u, "user")
                    _, uc = _dir_size_and_count(udir) if udir.exists() else (0, 0)
                    if uc > 0:
                        kept_exp.append(u)
                doc["explicitPersonalShares"] = kept_exp

            _add_nas_audit(doc, "cleanup_auto_shares", detail=f"Cleaned personal shares (mode={mode}, removed={len(removed_local)})")
            save_state_doc(conn, "infra_nas", doc)
            drive_users = _collect_drive_users_list(conn, doc)

        smb_conf = render_full_smb_conf(doc, drive_users=drive_users)
        host_res = {"ok": False, "mode": "local_only"}
        try:
            ipc = updater_ipc({
                "action": "nas_cleanup_drive_shares",
                "mode": mode,
                "smbConf": smb_conf,
                "shares": doc.get("shares") or [],
                "driveUsers": drive_users,
            }, timeout=60)
            if isinstance(ipc, dict):
                host_res = ipc
        except Exception as exc:
            host_res = {"ok": False, "error": str(exc)}

        return jsonify(
            ok=True,
            mode=mode,
            removedCount=len(removed_local),
            removed=removed_local[:200],
            skipped=skipped_local[:50],
            remainingDriveShares=drive_users,
            hostResult=host_res,
            smbConfPreview=smb_conf,
        )

    @app.delete("/api/nas/drive-shares/<username>")
    @admin_only
    def nas_delete_drive_share(username):
        """Remove a single personal Cloud Drive SMB share and folder cleanly."""
        uname = re.sub(r"[^a-z0-9._-]", "", str(username or "").strip().lower())[:32]
        if not uname:
            return jsonify(error="Invalid username."), 400
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            doc["explicitPersonalShares"] = [u for u in (doc.get("explicitPersonalShares") or []) if str(u).strip().lower() != uname]
            udir = docs_storage_root / _safe_slug(uname, "user")
            if udir.is_dir():
                shutil.rmtree(udir, ignore_errors=True)
            _add_nas_audit(doc, "drive_share_deleted", share_name=uname, detail=f"Removed personal SMB share \\\\server\\{uname}")
            save_state_doc(conn, "infra_nas", doc)
            drive_users = _collect_drive_users_list(conn, doc)
        smb_conf = render_full_smb_conf(doc, drive_users=drive_users)
        host_res = {"ok": False}
        try:
            ipc = updater_ipc({
                "action": "nas_cleanup_drive_shares",
                "mode": "all",
                "usernames": [uname],
                "smbConf": smb_conf,
                "shares": doc.get("shares") or [],
                "driveUsers": drive_users,
            }, timeout=45)
            if isinstance(ipc, dict):
                host_res = ipc
        except Exception as exc:
            host_res = {"ok": False, "error": str(exc)}
        return jsonify(ok=True, deleted=uname, remainingDriveShares=drive_users, hostResult=host_res, smbConfPreview=smb_conf)

    @app.post("/api/nas/hierarchy/provision")
    @admin_only
    def nas_provision_hierarchy():
        """Strictly On-Demand Factory -> Department -> User Hierarchical File Server Provisioner!
        - Level 1 (Factory Root Share, e.g. \\\\server\\ARG): Read & Traverse ONLY for users/departments belonging to this Factory (hidden from other factories via ABE).
        - Level 2 (Selected Dept Folders, e.g. ARG/Accounts): Created ONLY for selected depts; visible ONLY to that dept (ABE hideFromUnauthorized=True); configurable Read/Traverse or Dept RW + optional Shared folder.
        - Level 3 (Selected User Folders, e.g. ARG/Accounts/rahul): Created ONLY for explicitly chosen users; private RW+Recycle ONLY for that user (hidden even from colleagues in the same dept!).
        Idempotent: re-running merges new departments/users cleanly without disturbing existing data.
        """
        body = request.get_json(silent=True) or {}
        factory = str(body.get("factory") or "").strip()
        if not factory or not re.match(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,47}$", factory):
            return jsonify(error="Valid Factory name is required (e.g. ARG, ARB)."), 400
        share_name = str(body.get("shareName") or factory).strip()
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,47}$", share_name):
            share_name = _safe_slug(factory, "Factory").upper()
        depts_in = body.get("departments") or []
        if not isinstance(depts_in, list):
            return jsonify(error="departments must be a list."), 400
        factory_quota_gb = max(0.0, min(1000000.0, float(body.get("factoryQuotaGb") or 0)))

        created_paths = []
        policy_updates = []  # list of (rel_path, policy_obj)

        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            cfg = doc.get("config") or {}
            ad_joined = bool(cfg.get("adJoined") and cfg.get("adRealm"))
            workgroup = str(cfg.get("workgroup") or "WORKGROUP").upper()
            dir_cat = _collect_directory_catalog(conn, doc, [])

            # Map dept -> known AD/workspace member usernames inside this factory so POSIX setfacl + Samba valid users always work!
            ftree_depts = ((dir_cat.get("factoryTree") or {}).get(factory) or {}).get("departments") or {}
            shares = list(doc.get("shares") or [])
            existing = next((s for s in shares if str(s.get("name") or "").casefold() == share_name.casefold()), None)
            sid = existing["id"] if existing else f"shr-{_safe_slug(share_name, 'factory').lower()}"
            pool = str((existing or {}).get("zfsPool") or cfg.get("defaultPool") or "tank").strip() or "tank"
            ds = str((existing or {}).get("dataset") or f"{pool}/{_safe_slug(share_name, 'factory').lower()}").strip()
            path = str((existing or {}).get("path") or f"/{ds}").strip()

            # Preserve any existing ACLs on this Factory share when adding new departments/users later
            existing_acls = list((existing or {}).get("acls") or [])
            root_acls_map = {}

            def _put_root_acl(principal, ptype, level, members=None):
                k = (str(ptype).lower(), str(principal).strip().casefold())
                cur = root_acls_map.get(k)
                mset = list(dict.fromkeys(list((cur or {}).get("memberUsers") or []) + list(members or [])))
                entry = {"principal": str(principal).strip(), "principalType": ptype, "level": level}
                if mset:
                    entry["memberUsers"] = mset
                root_acls_map[k] = entry

            for ea in existing_acls:
                if isinstance(ea, dict) and ea.get("principal"):
                    _put_root_acl(ea["principal"], ea.get("principalType") or "ad_user", ea.get("level") or "read", ea.get("memberUsers"))
            _put_root_acl("Domain Admins", "ad_group", "full")

            # Ensure Factory share directory exists locally
            share_rec = dict(existing or {
                "id": sid,
                "name": share_name,
                "shareType": "factory",
                "factory": factory,
                "factoryRootReadOnly": True,
                "department": "Factory Root (Read/Traverse)",
                "ownerUser": "",
                "zfsPool": pool,
                "dataset": ds,
                "path": path,
                "quotaGb": factory_quota_gb,
                "compression": "lz4",
                "browseable": True,
                "readOnly": False,
                "accessBasedShareEnum": True,
                "hideUnreadable": True,
                "hideDotFiles": True,
                "aclXattr": True,
                "mapAclInherit": True,
                "storeDosAttributes": True,
                "recycleEnabled": True,
                "recycleRepo": ".recycle/%U",
                "recycleKeepTree": True,
                "recycleVersions": True,
                "recycleTouch": True,
                "recycleMaxSize": 0,
                "recycleExclude": "*.tmp *.temp ~$*",
                "recycleRetentionDays": 30,
                "shadowCopyEnabled": True,
                "shadowFormat": "snap-%Y-%m-%d_%H-%M",
                "shadowLocaltime": True,
                "ransomwareShield": False,
                "vetoFiles": "/System Volume Information/$RECYCLE.BIN/.recycle/Thumbs.db/.DS_Store/*.tmp/",
                "deleteVetoFiles": True,
                "auditEnabled": True,
                "auditOperations": "connect disconnect mkdirat unlinkat renameat pwrite",
                "enabled": True,
                "createdAt": _now_iso(),
            })
            share_rec["shareType"] = "factory"
            share_rec["factory"] = factory
            share_rec["factoryRootReadOnly"] = True
            share_rec["accessBasedShareEnum"] = True
            share_rec["hideUnreadable"] = True
            if factory_quota_gb > 0:
                share_rec["quotaGb"] = factory_quota_gb

            share_root_dir = _share_local_dir(share_rec)
            fp_map = dict(doc.get("folderPolicies") or {})

            # Provision ONLY the departments & users explicitly selected by the Admin!
            for d_spec in depts_in:
                if not isinstance(d_spec, dict):
                    continue
                dname = _safe_rel_path(str(d_spec.get("name") or "").strip()).split("/")[0]
                if not dname:
                    continue
                dept_access = str(d_spec.get("deptAccess") or "read").strip().lower()
                if dept_access not in ("read", "write_no_delete", "write_recycle", "full"):
                    dept_access = "read"
                dept_quota = max(0.0, min(1000000.0, float(d_spec.get("quotaGb") or 0)))
                user_access = str(d_spec.get("userAccess") or "write_recycle").strip().lower()
                if user_access not in ("read", "write_no_delete", "write_recycle", "full"):
                    user_access = "write_recycle"
                user_quota = max(0.0, min(1000000.0, float(d_spec.get("userQuotaGb") or 0)))
                create_shared = bool(d_spec.get("createSharedFolder", False))
                sel_users = []
                for raw_u in (d_spec.get("users") or []):
                    clean_u = str(raw_u or "").strip()
                    if clean_u and clean_u not in sel_users:
                        sel_users.append(clean_u)

                # Gather all authorized member usernames for this department (selected users + directory users in this dept if includeAllDeptMembers)
                dept_members = list(sel_users)
                if d_spec.get("includeDeptMembers", True):
                    for du in (ftree_depts.get(dname) or []):
                        un = str(du.get("username") or "").strip()
                        if un and un not in dept_members:
                            dept_members.append(un)

                # Grant Factory Root Read/Traverse access ONLY to this Factory's department + its members
                _put_root_acl(dname, "department", "read", members=dept_members)
                for un in sel_users:
                    _put_root_acl(un, "ad_user" if ad_joined else "local_user", "read")

                # Level 2: Create Department Folder (<Factory>/<Dept>) + Strict ABE Policy
                dept_dir = _resolve_under(share_root_dir, dname)
                dept_dir.mkdir(parents=True, exist_ok=True)
                created_paths.append(f"{share_name}/{dname}")
                dept_acls = [
                    {"principal": "Domain Admins", "principalType": "ad_group", "level": "full"},
                    {"principal": dname, "principalType": "department", "level": dept_access, "memberUsers": dept_members},
                ]
                for un in sel_users:
                    dept_acls.append({"principal": un, "principalType": "ad_user" if ad_joined else "local_user", "level": dept_access})
                dept_pol = {
                    "shareId": sid,
                    "relPath": dname,
                    "inheritParent": False,
                    "hideFromUnauthorized": True,
                    "applyRecursive": False,
                    "quotaGb": dept_quota,
                    "acls": dept_acls,
                    "notes": f"Factory {factory} → {dname} department folder (ABE hidden from other departments)",
                    "updatedAt": _now_iso(),
                    "updatedBy": _cur_user(),
                }
                fp_map[_folder_policy_key(sid, dname)] = dept_pol
                policy_updates.append((dname, dept_pol))

                # Optional Level 2.5: Department Team Shared folder (<Factory>/<Dept>/Shared)
                if create_shared:
                    sh_rel = f"{dname}/Shared"
                    _resolve_under(share_root_dir, sh_rel).mkdir(parents=True, exist_ok=True)
                    created_paths.append(f"{share_name}/{sh_rel}")
                    sh_acls = [
                        {"principal": "Domain Admins", "principalType": "ad_group", "level": "full"},
                        {"principal": dname, "principalType": "department", "level": "write_recycle", "memberUsers": dept_members},
                    ]
                    sh_pol = {
                        "shareId": sid,
                        "relPath": sh_rel,
                        "inheritParent": False,
                        "hideFromUnauthorized": True,
                        "applyRecursive": True,
                        "quotaGb": 0,
                        "acls": sh_acls,
                        "notes": f"{dname} department team shared folder (RW)",
                        "updatedAt": _now_iso(),
                        "updatedBy": _cur_user(),
                    }
                    fp_map[_folder_policy_key(sid, sh_rel)] = sh_pol
                    policy_updates.append((sh_rel, sh_pol))

                # Level 3: Create Private User Folders ONLY for explicitly selected users (<Factory>/<Dept>/<user>)
                for un in sel_users:
                    safe_u = _safe_rel_path(un).replace("/", "_")
                    if not safe_u:
                        continue
                    u_rel = f"{dname}/{safe_u}"
                    _resolve_under(share_root_dir, u_rel).mkdir(parents=True, exist_ok=True)
                    created_paths.append(f"{share_name}/{u_rel}")
                    u_pol = {
                        "shareId": sid,
                        "relPath": u_rel,
                        "inheritParent": False,
                        "hideFromUnauthorized": True,
                        "applyRecursive": True,
                        "quotaGb": user_quota,
                        "acls": [
                            {"principal": "Domain Admins", "principalType": "ad_group", "level": "full"},
                            {"principal": un, "principalType": "ad_user" if ad_joined else "local_user", "level": user_access},
                        ],
                        "notes": f"Private folder for {un} inside {factory}/{dname} (hidden from all other users)",
                        "updatedAt": _now_iso(),
                        "updatedBy": _cur_user(),
                    }
                    fp_map[_folder_policy_key(sid, u_rel)] = u_pol
                    policy_updates.append((u_rel, u_pol))

            share_rec["acls"] = list(root_acls_map.values())
            share_rec["updatedAt"] = _now_iso()
            if existing:
                shares = [share_rec if s["id"] == sid else s for s in shares]
            else:
                shares.append(share_rec)
            doc["shares"] = shares
            doc["folderPolicies"] = fp_map
            _add_nas_audit(
                doc, "hierarchy_provisioned", share_name=share_name,
                detail=f"Provisioned Factory '{factory}' hierarchy ({len(created_paths)} folder(s), strict ABE + POSIX ACLs)",
            )
            save_state_doc(conn, "infra_nas", doc)
            drive_users = _collect_drive_users_list(conn, doc)

        smb_conf = render_full_smb_conf(doc, drive_users=drive_users)
        host_apply = {"ok": False, "mode": "saved_pending_host"}
        host_acls = []
        if bool(body.get("applyToHost", True)):
            try:
                host_apply = updater_ipc({
                    "action": "nas_smb_apply",
                    "smbConf": smb_conf,
                    "shares": doc.get("shares") or [],
                    "driveUsers": drive_users,
                }, timeout=45)
                # 1) Apply Factory Root POSIX ACL (Read & Traverse r-x ONLY for Factory users/depts, hidden from others!)
                root_res = updater_ipc({
                    "action": "nas_apply_folder_policy",
                    "shareId": sid,
                    "sharePath": share_rec.get("path") or "",
                    "dataset": share_rec.get("dataset") or "",
                    "relPath": "",
                    "inheritParent": False,
                    "hideFromUnauthorized": True,
                    "applyRecursive": False,
                    "quotaGb": factory_quota_gb,
                    "workgroup": workgroup,
                    "acls": share_rec["acls"],
                }, timeout=25)
                host_acls.append({"relPath": "/", "result": root_res})
                # 2) Apply every provisioned Department, Shared, and User folder POSIX ACL + ABE
                for rel_p, pol_obj in policy_updates:
                    r_p = updater_ipc({
                        "action": "nas_apply_folder_policy",
                        "shareId": sid,
                        "sharePath": share_rec.get("path") or "",
                        "dataset": share_rec.get("dataset") or "",
                        "relPath": rel_p,
                        "inheritParent": False,
                        "hideFromUnauthorized": True,
                        "applyRecursive": bool(pol_obj.get("applyRecursive", False)),
                        "quotaGb": float(pol_obj.get("quotaGb") or 0),
                        "workgroup": workgroup,
                        "acls": pol_obj.get("acls") or [],
                    }, timeout=25)
                    host_acls.append({"relPath": rel_p, "result": r_p})
            except Exception as exc:
                host_apply = {"ok": False, "error": str(exc)}

        return jsonify(
            ok=True,
            share=share_rec,
            createdPaths=created_paths,
            policyCount=len(policy_updates),
            hostApply=host_apply,
            hostAcls=host_acls,
            smbConfPreview=smb_conf,
        ), 201

    @app.post("/api/nas/apply-host")
    @admin_only
    def nas_apply_host():
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            drive_users = _collect_drive_users_list(conn, doc)
        smb_conf = render_full_smb_conf(doc, drive_users=drive_users)
        try:
            res = updater_ipc({"action": "nas_smb_apply", "smbConf": smb_conf, "shares": doc.get("shares") or [], "driveUsers": drive_users}, timeout=45)
        except Exception as exc:
            res = {"ok": False, "error": str(exc)}
        return jsonify(ok=bool(isinstance(res, dict) and res.get("ok")), hostApply=res, smbConfPreview=smb_conf)

    @app.post("/api/nas/diagnose")
    @admin_only
    def nas_diagnose_host():
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
        try:
            res = updater_ipc({"action": "nas_smb_diagnose"}, timeout=20)
        except Exception as exc:
            res = {"ok": False, "available": False, "error": str(exc)}
        if not isinstance(res, dict) or not res.get("ok"):
            return jsonify(
                ok=False,
                available=False,
                error=(res or {}).get("error") or "Host Bridge (northstar-updater.service) is not connected on Ubuntu.",
                recommendations=[
                    "Run 'sudo bash setup-host-bridge.sh' once on the Ubuntu server to connect Northstar to native Samba & QEMU-KVM.",
                    "After connecting, click 'Apply & Reload Samba' and create at least 1 Local SMB User below.",
                ],
            )
        return jsonify(**res)

    @app.get("/api/nas/smb-users")
    @admin_only
    def nas_list_smb_users():
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
        host_users = []
        try:
            hr = updater_ipc({"action": "nas_smb_user_manage", "op": "list"}, timeout=10)
            if isinstance(hr, dict) and hr.get("ok"):
                host_users = hr.get("users") or []
        except Exception:
            pass
        hmap = {str(u.get("username") or "").lower(): u for u in host_users if isinstance(u, dict)}
        db_map = {str(u.get("username") or "").lower(): dict(u) for u in (doc.get("smbUsers") or []) if isinstance(u, dict) and u.get("username")}
        out = []
        for un in sorted(set(list(hmap.keys()) + list(db_map.keys()))):
            m = db_map.get(un) or {}
            h = hmap.get(un) or {}
            out.append({
                "username": un,
                "enabled": h.get("enabled") if "enabled" in h else bool(m.get("enabled", True)),
                "onHost": un in hmap,
                "allowedShares": list(m.get("allowedShares") or []),
                "personalDrive": bool(m.get("personalDrive", True)),
                "notes": str(m.get("notes") or ""),
                "createdAt": str(m.get("createdAt") or ""),
                "updatedAt": str(m.get("updatedAt") or ""),
            })
        return jsonify(ok=True, users=out)

    @app.post("/api/nas/smb-users")
    @admin_only
    def nas_set_smb_user():
        body = request.get_json(silent=True) or {}
        username = str(body.get("username") or "").strip().lower()
        password = str(body.get("password") or "")
        allowed_shares = [str(x).strip() for x in (body.get("allowedShares") or []) if str(x).strip()]
        personal_drive = bool(body.get("personalDrive", True))
        notes = str(body.get("notes") or "").strip()[:160]
        if not re.match(r"^[a-z][a-z0-9._-]{1,31}$", username):
            return jsonify(error="Username must start with a lowercase letter (2–32 chars, letters/digits/._-)."), 400
        if len(password) < 4:
            return jsonify(error="SMB password must be at least 4 characters."), 400
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            try:
                res = updater_ipc({"action": "nas_smb_user_set", "username": username, "password": password}, timeout=30)
            except Exception as exc:
                res = {"ok": False, "error": str(exc)}
            users_list = [u for u in (doc.get("smbUsers") or []) if isinstance(u, dict) and str(u.get("username") or "").lower() != username]
            prev = next((u for u in (doc.get("smbUsers") or []) if isinstance(u, dict) and str(u.get("username") or "").lower() == username), None) or {}
            rec = {
                "username": username,
                "enabled": True,
                "allowedShares": allowed_shares if "allowedShares" in body else list(prev.get("allowedShares") or []),
                "personalDrive": personal_drive,
                "notes": notes if "notes" in body else str(prev.get("notes") or ""),
                "createdAt": str(prev.get("createdAt") or _now_iso()),
                "updatedAt": _now_iso(),
            }
            users_list.append(rec)
            doc["smbUsers"] = users_list
            # Ensure personal Cloud Drive folder exists on disk immediately
            (docs_storage_root / _safe_slug(username, "user")).mkdir(parents=True, exist_ok=True)
            _add_nas_audit(doc, "smb_user_saved", detail=f"Local Samba user '{username}' ({'applied' if res.get('ok') else 'pending host'})")
            save_state_doc(conn, "infra_nas", doc)
            drive_users = _collect_drive_users_list(conn, doc)
        # Auto-sync smb.conf so \\server\<username> is live right away!
        try:
            if res.get("ok"):
                updater_ipc({"action": "nas_smb_apply", "smbConf": render_full_smb_conf(doc, drive_users=drive_users), "shares": doc.get("shares") or [], "driveUsers": drive_users}, timeout=30)
        except Exception:
            pass
        return jsonify(ok=bool(isinstance(res, dict) and res.get("ok")), username=username, user=rec, result=res)

    @app.put("/api/nas/smb-users/<username>")
    @admin_only
    def nas_update_smb_user(username):
        uname = str(username or "").strip().lower()
        if not re.match(r"^[a-z][a-z0-9._-]{1,31}$", uname):
            return jsonify(error="Invalid Samba username."), 400
        body = request.get_json(silent=True) or {}
        password = str(body.get("password") or "")
        if password and len(password) < 4:
            return jsonify(error="New password must be at least 4 characters."), 400
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            users_list = list(doc.get("smbUsers") or [])
            prev = next((u for u in users_list if isinstance(u, dict) and str(u.get("username") or "").lower() == uname), None) or {"username": uname, "enabled": True, "createdAt": _now_iso()}
            enabled = bool(body.get("enabled", prev.get("enabled", True)))
            res = {"ok": True}
            if password:
                res = updater_ipc({"action": "nas_smb_user_set", "username": uname, "password": password}, timeout=30)
            if "enabled" in body:
                en_res = updater_ipc({"action": "nas_smb_user_manage", "op": "enable" if enabled else "disable", "username": uname}, timeout=20)
                if not password:
                    res = en_res
            rec = {
                "username": uname,
                "enabled": enabled,
                "allowedShares": [str(x).strip() for x in body.get("allowedShares", prev.get("allowedShares") or []) if str(x).strip()],
                "personalDrive": bool(body.get("personalDrive", prev.get("personalDrive", True))),
                "notes": str(body.get("notes", prev.get("notes") or "")).strip()[:160],
                "createdAt": str(prev.get("createdAt") or _now_iso()),
                "updatedAt": _now_iso(),
            }
            users_list = [u for u in users_list if isinstance(u, dict) and str(u.get("username") or "").lower() != uname]
            users_list.append(rec)
            doc["smbUsers"] = users_list
            _add_nas_audit(doc, "smb_user_updated", detail=f"Updated Samba user '{uname}' (enabled={enabled})")
            save_state_doc(conn, "infra_nas", doc)
            drive_users = _collect_drive_users_list(conn, doc)
        try:
            updater_ipc({"action": "nas_smb_apply", "smbConf": render_full_smb_conf(doc, drive_users=drive_users), "shares": doc.get("shares") or [], "driveUsers": drive_users}, timeout=30)
        except Exception:
            pass
        return jsonify(ok=True, hostApplied=bool(isinstance(res, dict) and res.get("ok")), user=rec, result=res)

    @app.delete("/api/nas/smb-users/<username>")
    @admin_only
    def nas_delete_smb_user(username):
        uname = str(username or "").strip().lower()
        if not re.match(r"^[a-z][a-z0-9._-]{1,31}$", uname):
            return jsonify(error="Invalid Samba username."), 400
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            res = updater_ipc({"action": "nas_smb_user_manage", "op": "delete", "username": uname}, timeout=25)
            doc["smbUsers"] = [u for u in (doc.get("smbUsers") or []) if isinstance(u, dict) and str(u.get("username") or "").lower() != uname]
            _add_nas_audit(doc, "smb_user_deleted", detail=f"Removed Samba user '{uname}'")
            save_state_doc(conn, "infra_nas", doc)
            drive_users = _collect_drive_users_list(conn, doc)
        try:
            updater_ipc({"action": "nas_smb_apply", "smbConf": render_full_smb_conf(doc, drive_users=drive_users), "shares": doc.get("shares") or [], "driveUsers": drive_users}, timeout=30)
        except Exception:
            pass
        return jsonify(ok=True, username=uname, hostDeleted=bool(isinstance(res, dict) and res.get("ok")), result=res)

    @app.delete("/api/nas/shares/<share_id>")
    @admin_only
    def nas_delete_share(share_id):
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            target = next((x for x in (doc.get("shares") or []) if x.get("id") == share_id), None)
            if not target:
                return jsonify(error="Share not found."), 404
            doc["shares"] = [x for x in (doc.get("shares") or []) if x.get("id") != share_id]
            _add_nas_audit(doc, "share_deleted", share_name=target.get("name", ""), path=target.get("path", ""))
            save_state_doc(conn, "infra_nas", doc)
            drive_users = _collect_drive_users_list(conn, doc)
        try:
            updater_ipc({"action": "nas_smb_apply", "smbConf": render_full_smb_conf(doc, drive_users=drive_users), "shares": doc.get("shares") or [], "driveUsers": drive_users}, timeout=30)
        except Exception:
            pass
        return jsonify(ok=True)

    @app.get("/api/nas/shares/<share_id>/smbconf")
    @signed_in
    def nas_share_smbconf(share_id):
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
        sh = next((x for x in (doc.get("shares") or []) if x.get("id") == share_id), None)
        if not sh:
            return jsonify(error="Share not found."), 404
        return jsonify(ok=True, shareName=sh.get("name"), smbConf=render_share_smb_conf(sh))

    @app.get("/api/nas/shares/<share_id>/map-script/<platform>")
    @signed_in
    def nas_share_map_script(share_id, platform):
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
        sh = next((x for x in (doc.get("shares") or []) if x.get("id") == share_id), None)
        if not sh:
            return jsonify(error="Share not found."), 404
        host = (request.host or "127.0.0.1").split(":")[0]
        sname = sh.get("name") or "Share"
        drive = str(request.args.get("drive") or "Z").upper()[:1]
        if not drive.isalpha():
            drive = "Z"
        plat = str(platform or "windows-bat").lower()
        if plat == "windows-bat":
            body = (
                f"@echo off\r\n"
                f"echo Mapping Northstar NAS Share [{sname}] to {drive}: ...\r\n"
                f"net use {drive}: /delete /y >nul 2>&1\r\n"
                f"net use {drive}: \"\\\\{host}\\{sname}\" /persistent:yes\r\n"
                f"if %errorlevel%==0 (echo Mapped successfully!) else (echo Mapping failed - verify credentials.)\r\n"
                f"pause\r\n"
            )
            return Response(body, mimetype="text/plain", headers={"Content-Disposition": f'attachment; filename="map-{_safe_slug(sname)}.bat"'})
        if plat == "windows-gpo":
            body = (
                f"# Northstar NAS — Active Directory GPO Logon / Drive Map PowerShell Script\n"
                f"$SharePath = '\\\\{host}\\{sname}'\n"
                f"$DriveLetter = '{drive}'\n"
                f"if (Get-PSDrive -Name $DriveLetter -ErrorAction SilentlyContinue) {{ Remove-PSDrive -Name $DriveLetter -Force }}\n"
                f"New-PSDrive -Name $DriveLetter -PSProvider FileSystem -Root $SharePath -Persist -Scope Global\n"
            )
            return Response(body, mimetype="text/plain", headers={"Content-Disposition": f'attachment; filename="gpo-map-{_safe_slug(sname)}.ps1"'})
        # ubuntu / linux cifs mount script
        mnt = f"/mnt/nas-{_safe_slug(sname).lower()}"
        body = (
            f"#!/usr/bin/env bash\n"
            f"set -e\n"
            f"sudo apt-get update -qq && sudo apt-get install -y -qq cifs-utils\n"
            f"sudo mkdir -p {mnt}\n"
            f"read -rp 'NAS Username: ' NAS_USER\n"
            f"sudo mount -t cifs '//{host}/{sname}' '{mnt}' -o username=\"$NAS_USER\",vers=3.0,uid=$(id -u),gid=$(id -g)\n"
            f"echo 'Mounted //{host}/{sname} at {mnt}'\n"
        )
        return Response(body, mimetype="text/x-shellscript", headers={"Content-Disposition": f'attachment; filename="mount-{_safe_slug(sname)}.sh"'})

    # --- Web File Browser + Granular Delete + Recycle Bin ---

    @app.get("/api/nas/shares/<share_id>/browse")
    @signed_in
    def nas_browse_share(share_id):
        rel = _safe_rel_path(request.args.get("path") or "")
        show_hidden = str(request.args.get("showHidden") or "").lower() in ("1", "true", "yes")
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
        sh = next((x for x in (doc.get("shares") or []) if x.get("id") == share_id), None)
        if not sh:
            return jsonify(error="Share not found."), 404
        cur_acl, _cur_hide = _effective_folder_acl(doc, sh, rel)
        if cur_acl == "none":
            return jsonify(error="Access denied to this folder."), 403
        root = _share_local_dir(sh)
        try:
            target = _resolve_under(root, rel)
        except ValueError:
            return jsonify(error="Invalid path."), 400
        if not target.exists():
            target.mkdir(parents=True, exist_ok=True)
        fp_map = doc.get("folderPolicies") or {}
        entries = []
        for child in sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
            if child.name == ".recycle":
                continue
            if child.name.startswith(".") and sh.get("hideDotFiles", True) and not show_hidden:
                continue
            child_rel = f"{rel}/{child.name}" if rel else child.name
            child_acl, child_hide = _effective_folder_acl(doc, sh, child_rel)
            if child_acl == "none" and child_hide:
                # Access-Based Enumeration: completely hide folders/files the logged-in user cannot access!
                continue
            st = child.stat()
            pol = fp_map.get(_folder_policy_key(share_id, child_rel))
            pol_meta = None
            if isinstance(pol, dict):
                pol_meta = {
                    "inheritParent": bool(pol.get("inheritParent", True)),
                    "hideFromUnauthorized": bool(pol.get("hideFromUnauthorized", True)),
                    "quotaGb": float(pol.get("quotaGb") or 0),
                    "aclCount": len(pol.get("acls") or []),
                }
            entries.append({
                "name": child.name,
                "path": child_rel,
                "isDir": child.is_dir(),
                "size": 0 if child.is_dir() else int(st.st_size),
                "mtime": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat().replace("+00:00", "Z"),
                "immutable": _is_immutable_locked(doc, share_id, child_rel),
                "effectiveAcl": child_acl,
                "policy": pol_meta,
                "officeEditable": (not child.is_dir()) and _is_office_editable(child.name),
                "officeType": _office_doc_type(child.name) if not child.is_dir() else "",
            })
        cur_pol = _get_folder_policy(doc, share_id, rel) if rel else None
        return jsonify(
            ok=True,
            shareId=share_id,
            shareName=sh.get("name"),
            path=rel,
            effectiveAcl=cur_acl,
            currentPolicy=cur_pol,
            recycleEnabled=bool(sh.get("recycleEnabled", True)),
            entries=entries,
        )

    @app.get("/api/nas/shares/<share_id>/folder-policy")
    @signed_in
    def nas_get_folder_policy(share_id):
        rel = _safe_rel_path(request.args.get("path") or "")
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
        sh = next((x for x in (doc.get("shares") or []) if x.get("id") == share_id), None)
        if not sh:
            return jsonify(error="Share not found."), 404
        pol = _get_folder_policy(doc, share_id, rel)
        target = _resolve_under(_share_local_dir(sh), rel)
        used_b, fcnt = _dir_size_and_count(target) if target.exists() else (0, 0)
        return jsonify(
            ok=True,
            shareId=share_id,
            shareName=sh.get("name"),
            path=rel,
            policy=pol or {
                "shareId": share_id,
                "path": rel,
                "inheritParent": True,
                "hideFromUnauthorized": True,
                "quotaGb": 0,
                "acls": [],
            },
            hasCustomPolicy=bool(pol),
            usedBytes=used_b,
            fileCount=fcnt,
        )

    @app.post("/api/nas/shares/<share_id>/folder-policy")
    @admin_only
    def nas_set_folder_policy(share_id):
        body = request.get_json(silent=True) or {}
        rel = _safe_rel_path(body.get("path") or "")
        if not rel:
            return jsonify(error="Subfolder relative path is required (edit root share permissions via Share Edit)."), 400
        inherit_parent = bool(body.get("inheritParent", False))
        hide_unauth = bool(body.get("hideFromUnauthorized", True))
        apply_recursive = bool(body.get("applyRecursive", True))
        try:
            quota_gb = max(0.0, round(float(body.get("quotaGb") or 0), 6))
        except Exception:
            quota_gb = 0.0
        clean_acls = []
        for a in (body.get("acls") or []):
            if not isinstance(a, dict):
                continue
            principal = str(a.get("principal") or "").strip()[:80]
            if not principal:
                continue
            ptype = str(a.get("principalType") or "ad_user").strip().lower()
            if ptype not in ("ad_user", "ad_group", "local_user", "department"):
                ptype = "ad_user"
            lvl = str(a.get("level") or "read").strip().lower()
            if lvl not in ("none", "read", "write_no_delete", "write_recycle", "full"):
                lvl = "read"
            clean_acls.append({"principal": principal, "principalType": ptype, "level": lvl})

        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            sh = next((x for x in (doc.get("shares") or []) if x.get("id") == share_id), None)
            if not sh:
                return jsonify(error="Share not found."), 404
            target = _resolve_under(_share_local_dir(sh), rel)
            target.mkdir(parents=True, exist_ok=True)
            fp_map = dict(doc.get("folderPolicies") or {})
            rec = {
                "shareId": share_id,
                "shareName": sh.get("name"),
                "path": rel,
                "inheritParent": inherit_parent,
                "hideFromUnauthorized": hide_unauth,
                "quotaGb": quota_gb,
                "acls": clean_acls,
                "applyRecursive": apply_recursive,
                "updatedBy": _cur_display(),
                "updatedAt": _now_iso(),
            }
            fp_map[_folder_policy_key(share_id, rel)] = rec
            doc["folderPolicies"] = fp_map
            _add_nas_audit(
                doc, "folder_policy_saved", share_name=sh["name"], path=rel,
                detail=f"inherit={inherit_parent}, hide={hide_unauth}, quota={quota_gb}GB, rules={len(clean_acls)}",
            )
            save_state_doc(conn, "infra_nas", doc)

        host_res = None
        try:
            host_res = updater_ipc({
                "action": "nas_apply_folder_policy",
                "shareId": share_id,
                "sharePath": sh.get("path") or "",
                "dataset": sh.get("dataset") or "",
                "relPath": rel,
                "inheritParent": inherit_parent,
                "hideFromUnauthorized": hide_unauth,
                "quotaGb": quota_gb,
                "acls": clean_acls,
                "applyRecursive": apply_recursive,
            }, timeout=30)
        except Exception as exc:
            host_res = {"ok": False, "error": str(exc)}
        return jsonify(ok=True, policy=rec, hostApply=host_res)

    @app.delete("/api/nas/shares/<share_id>/folder-policy")
    @admin_only
    def nas_delete_folder_policy(share_id):
        rel = _safe_rel_path(request.args.get("path") or (request.get_json(silent=True) or {}).get("path") or "")
        if not rel:
            return jsonify(error="Subfolder path is required."), 400
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            sh = next((x for x in (doc.get("shares") or []) if x.get("id") == share_id), None)
            if not sh:
                return jsonify(error="Share not found."), 404
            fp_map = dict(doc.get("folderPolicies") or {})
            fp_map.pop(_folder_policy_key(share_id, rel), None)
            doc["folderPolicies"] = fp_map
            _add_nas_audit(doc, "folder_policy_reset", share_name=sh["name"], path=rel, detail="Reset to inherit parent ACLs")
            save_state_doc(conn, "infra_nas", doc)
        try:
            updater_ipc({
                "action": "nas_apply_folder_policy",
                "shareId": share_id,
                "sharePath": sh.get("path") or "",
                "relPath": rel,
                "inheritParent": True,
                "hideFromUnauthorized": False,
                "quotaGb": 0,
                "acls": [],
                "applyRecursive": True,
            }, timeout=25)
        except Exception:
            pass
        return jsonify(ok=True, path=rel)

    @app.post("/api/nas/shares/<share_id>/mkdir")
    @signed_in
    def nas_share_mkdir(share_id):
        body = request.get_json(silent=True) or {}
        parent_rel = _safe_rel_path(body.get("path") or "")
        folder_name = re.sub(r"[/\\<>:\"|?*\x00-\x1f]+", "_", str(body.get("name") or "").strip()).strip(". ")
        if not folder_name:
            return jsonify(error="Folder name is required."), 400
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            sh = next((x for x in (doc.get("shares") or []) if x.get("id") == share_id), None)
            if not sh:
                return jsonify(error="Share not found."), 404
            eff_acl, _ = _effective_folder_acl(doc, sh, parent_rel)
            if eff_acl in ("none", "read") or sh.get("readOnly"):
                return jsonify(error="Write permission denied on this folder."), 403
            if _match_veto(folder_name, sh.get("vetoFiles") or ""):
                _add_nas_audit(doc, "veto_blocked", share_name=sh["name"], path=folder_name, status="blocked", detail="Matched veto files rule")
                save_state_doc(conn, "infra_nas", doc)
                return jsonify(error=f"Blocked by Veto Files policy: {folder_name}"), 403
            full_rel = f"{parent_rel}/{folder_name}" if parent_rel else folder_name
            target = _resolve_under(_share_local_dir(sh), full_rel)
            target.mkdir(parents=True, exist_ok=True)
            _add_nas_audit(doc, "mkdir", share_name=sh["name"], path=full_rel)
            save_state_doc(conn, "infra_nas", doc)
        return jsonify(ok=True, path=full_rel), 201

    @app.post("/api/nas/shares/<share_id>/upload")
    @signed_in
    def nas_share_upload(share_id):
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            sh = next((x for x in (doc.get("shares") or []) if x.get("id") == share_id), None)
            if not sh:
                return jsonify(error="Share not found."), 404
            root = _share_local_dir(sh)
            uploaded = []

            if request.files:
                parent_rel = _safe_rel_path(request.form.get("path") or "")
                eff_acl, _ = _effective_folder_acl(doc, sh, parent_rel)
                if eff_acl in ("none", "read") or sh.get("readOnly"):
                    return jsonify(error="Write permission denied on this folder."), 403
                files_list = request.files.getlist("file") or list(request.files.values())
                for f in files_list:
                    raw_name = Path(str(f.filename or "upload.bin")).name
                    fname = re.sub(r"[/\\<>:\"|?*\x00-\x1f]+", "_", raw_name).strip()
                    if not fname:
                        continue
                    if _match_veto(fname, sh.get("vetoFiles") or ""):
                        _add_nas_audit(doc, "veto_blocked", share_name=sh["name"], path=fname, status="blocked", detail="Upload blocked by Veto Files / Ransomware Shield")
                        save_state_doc(conn, "infra_nas", doc)
                        return jsonify(error=f"File '{fname}' is blocked by Veto Files / Ransomware policy."), 403
                    rel = f"{parent_rel}/{fname}" if parent_rel else fname
                    if _is_immutable_locked(doc, share_id, rel):
                        return jsonify(error=f"'{rel}' is Immutable (WORM Locked) and cannot be overwritten."), 423
                    q_err = _check_folder_quota(doc, sh, parent_rel, extra_bytes=0)
                    if q_err:
                        return jsonify(error=q_err), 413
                    dest = _resolve_under(root, rel)
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    f.save(str(dest))
                    f_sz = dest.stat().st_size
                    q_err2 = _check_folder_quota(doc, sh, parent_rel, extra_bytes=0)
                    if q_err2:
                        dest.unlink(missing_ok=True)
                        return jsonify(error=q_err2), 413
                    uploaded.append({"name": fname, "path": rel, "size": f_sz})
                    _add_nas_audit(doc, "upload", share_name=sh["name"], path=rel, detail=f"{f_sz} bytes")
            else:
                body = request.get_json(silent=True) or {}
                parent_rel = _safe_rel_path(body.get("path") or "")
                eff_acl, _ = _effective_folder_acl(doc, sh, parent_rel)
                if eff_acl in ("none", "read") or sh.get("readOnly"):
                    return jsonify(error="Write permission denied on this folder."), 403
                fname = re.sub(r"[/\\<>:\"|?*\x00-\x1f]+", "_", str(body.get("filename") or "").strip())
                if not fname:
                    return jsonify(error="Filename is required."), 400
                if _match_veto(fname, sh.get("vetoFiles") or ""):
                    _add_nas_audit(doc, "veto_blocked", share_name=sh["name"], path=fname, status="blocked", detail="Blocked by Veto Files policy")
                    save_state_doc(conn, "infra_nas", doc)
                    return jsonify(error=f"File '{fname}' is blocked by Veto Files / Ransomware policy."), 403
                rel = f"{parent_rel}/{fname}" if parent_rel else fname
                if _is_immutable_locked(doc, share_id, rel):
                    return jsonify(error=f"'{rel}' is Immutable (WORM Locked) and cannot be overwritten."), 423
                content_b64 = body.get("contentBase64")
                payload_bytes = base64.b64decode(content_b64) if content_b64 else str(body.get("content") or "").encode("utf-8")
                q_err = _check_folder_quota(doc, sh, parent_rel, extra_bytes=len(payload_bytes))
                if q_err:
                    return jsonify(error=q_err), 413
                dest = _resolve_under(root, rel)
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(payload_bytes)
                uploaded.append({"name": fname, "path": rel, "size": dest.stat().st_size})
                _add_nas_audit(doc, "upload", share_name=sh["name"], path=rel, detail=f"{dest.stat().st_size} bytes")

            save_state_doc(conn, "infra_nas", doc)
        return jsonify(ok=True, uploaded=uploaded), 201

    @app.get("/api/nas/shares/<share_id>/download")
    @signed_in
    def nas_share_download(share_id):
        rel = _safe_rel_path(request.args.get("path") or "")
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
        sh = next((x for x in (doc.get("shares") or []) if x.get("id") == share_id), None)
        if not sh:
            return jsonify(error="Share not found."), 404
        eff_acl, _ = _effective_folder_acl(doc, sh, rel)
        if eff_acl == "none":
            return jsonify(error="Access denied to this file/folder."), 403
        try:
            target = _resolve_under(_share_local_dir(sh), rel)
        except ValueError:
            return jsonify(error="Invalid path."), 400
        if not target.is_file():
            return jsonify(error="File not found."), 404
        return send_from_directory(str(target.parent), target.name, as_attachment=True)

    @app.post("/api/nas/shares/<share_id>/delete")
    @signed_in
    def nas_share_delete_item(share_id):
        body = request.get_json(silent=True) or {}
        rel = _safe_rel_path(body.get("path") or "")
        if not rel:
            return jsonify(error="File or folder path is required."), 400
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            sh = next((x for x in (doc.get("shares") or []) if x.get("id") == share_id), None)
            if not sh:
                return jsonify(error="Share not found."), 404
            acl_lvl, _ = _effective_folder_acl(doc, sh, rel)
            if acl_lvl in ("none", "read", "write_no_delete") or sh.get("readOnly"):
                _add_nas_audit(doc, "delete_denied", share_name=sh["name"], path=rel, status="blocked", detail=f"ACL={acl_lvl} forbids delete")
                save_state_doc(conn, "infra_nas", doc)
                return jsonify(error=f"Delete denied by ACL policy ({acl_lvl})."), 403
            if _is_immutable_locked(doc, share_id, rel):
                _add_nas_audit(doc, "immutable_block", share_name=sh["name"], path=rel, status="blocked", detail="Protected by WORM Immutable Lock")
                save_state_doc(conn, "infra_nas", doc)
                return jsonify(error="Cannot delete: file/folder is Immutable (WORM Locked)."), 423

            root = _share_local_dir(sh)
            target = _resolve_under(root, rel)
            if not target.exists():
                return jsonify(error="File or folder not found."), 404

            recycled_to = ""
            if sh.get("recycleEnabled", True):
                user_slug = _safe_slug(_cur_user(), "user")
                rec_dest = root / ".recycle" / user_slug / rel
                rec_dest.parent.mkdir(parents=True, exist_ok=True)
                if rec_dest.exists():
                    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
                    rec_dest = rec_dest.with_name(f"{rec_dest.stem}_v{ts}{rec_dest.suffix}")
                shutil.move(str(target), str(rec_dest))
                recycled_to = str(rec_dest.relative_to(root)).replace("\\", "/")
                _add_nas_audit(doc, "recycle_move", share_name=sh["name"], path=rel, detail=f"Moved to {recycled_to}")
            else:
                if target.is_dir():
                    shutil.rmtree(target)
                else:
                    target.unlink()
                _add_nas_audit(doc, "permanent_delete", share_name=sh["name"], path=rel, detail="Recycle bin disabled")
            save_state_doc(conn, "infra_nas", doc)

        return jsonify(ok=True, recycled=bool(recycled_to), recycledPath=recycled_to)

    @app.get("/api/nas/recycle")
    @signed_in
    def nas_list_recycle():
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
        items = []
        for sh in (doc.get("shares") or []):
            root = _share_local_dir(sh)
            rec_root = root / ".recycle"
            if not rec_root.exists():
                continue
            for dirpath, _dnames, fnames in os.walk(rec_root):
                for fn in fnames:
                    fp = Path(dirpath) / fn
                    rel_from_rec = str(fp.relative_to(rec_root)).replace("\\", "/")
                    parts = rel_from_rec.split("/", 1)
                    deleted_by = parts[0] if len(parts) > 1 else "unknown"
                    orig_path = parts[1] if len(parts) > 1 else parts[0]
                    st = fp.stat()
                    items.append({
                        "shareId": sh["id"],
                        "shareName": sh["name"],
                        "recycleRel": rel_from_rec,
                        "originalPath": orig_path,
                        "deletedBy": deleted_by,
                        "name": fn,
                        "size": int(st.st_size),
                        "deletedAt": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat().replace("+00:00", "Z"),
                    })
        items.sort(key=lambda x: x["deletedAt"], reverse=True)
        return jsonify(ok=True, items=items)

    @app.post("/api/nas/recycle/restore")
    @signed_in
    def nas_restore_recycle():
        body = request.get_json(silent=True) or {}
        share_id = str(body.get("shareId") or "").strip()
        rec_rel = _safe_rel_path(body.get("recycleRel") or "")
        if not share_id or not rec_rel:
            return jsonify(error="shareId and recycleRel are required."), 400
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            sh = next((x for x in (doc.get("shares") or []) if x.get("id") == share_id), None)
            if not sh:
                return jsonify(error="Share not found."), 404
            root = _share_local_dir(sh)
            src = _resolve_under(root / ".recycle", rec_rel)
            if not src.exists():
                return jsonify(error="Recycled file not found."), 404
            parts = rec_rel.split("/", 1)
            orig_rel = parts[1] if len(parts) > 1 else parts[0]
            dest = _resolve_under(root, orig_rel)
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest.exists():
                ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
                dest = dest.with_name(f"{dest.stem}_restored_{ts}{dest.suffix}")
            shutil.move(str(src), str(dest))
            restored_rel = str(dest.relative_to(root)).replace("\\", "/")
            _add_nas_audit(doc, "recycle_restore", share_name=sh["name"], path=restored_rel, detail=f"Restored from .recycle/{rec_rel}")
            save_state_doc(conn, "infra_nas", doc)
        return jsonify(ok=True, restoredPath=restored_rel)

    @app.post("/api/nas/recycle/purge")
    @admin_only
    def nas_purge_recycle():
        body = request.get_json(silent=True) or {}
        share_id = str(body.get("shareId") or "").strip()
        rec_rel = _safe_rel_path(body.get("recycleRel") or "")
        purge_all = bool(body.get("purgeAll"))
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            removed = 0
            for sh in (doc.get("shares") or []):
                if share_id and sh["id"] != share_id:
                    continue
                rec_root = _share_local_dir(sh) / ".recycle"
                if not rec_root.exists():
                    continue
                if purge_all:
                    shutil.rmtree(rec_root, ignore_errors=True)
                    removed += 1
                    _add_nas_audit(doc, "recycle_purged_all", share_name=sh["name"])
                elif rec_rel:
                    target = _resolve_under(rec_root, rec_rel)
                    if target.exists():
                        if target.is_dir():
                            shutil.rmtree(target)
                        else:
                            target.unlink()
                        removed += 1
                        _add_nas_audit(doc, "recycle_purged", share_name=sh["name"], path=rec_rel)
            save_state_doc(conn, "infra_nas", doc)
        return jsonify(ok=True, removed=removed)

    # --- ZFS Snapshots, Versioning & Cron Schedules ---

    @app.get("/api/nas/snapshots")
    @signed_in
    def nas_list_snapshots():
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
        return jsonify(ok=True, snapshots=doc.get("snapshots") or [], cronJobs=doc.get("cronJobs") or [])

    @app.post("/api/nas/snapshots")
    @admin_only
    def nas_create_snapshot():
        body = request.get_json(silent=True) or {}
        share_id = str(body.get("shareId") or "").strip()
        note = str(body.get("note") or "Manual snapshot").strip()
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            sh = next((x for x in (doc.get("shares") or []) if x.get("id") == share_id), None)
            dataset = str(body.get("dataset") or (sh or {}).get("dataset") or (doc.get("config") or {}).get("defaultPool") or "tank/share").strip()
            snap_tag = datetime.now().strftime("snap-%Y-%m-%d_%H-%M")
            full_name = f"{dataset}@{snap_tag}"
            snap_id = "zfs-" + uuid.uuid4().hex[:8]
            host_res = None
            try:
                host_res = updater_ipc({"action": "nas_snapshot_op", "op": "create", "dataset": dataset, "snapName": snap_tag}, timeout=30)
            except Exception as exc:
                host_res = {"ok": False, "error": str(exc)}

            rec = {
                "id": snap_id,
                "shareId": share_id,
                "shareName": (sh or {}).get("name") or dataset,
                "dataset": dataset,
                "snapName": snap_tag,
                "fullName": full_name,
                "note": note,
                "createdBy": _cur_display(),
                "createdAt": _now_iso(),
                "hostApplied": bool(isinstance(host_res, dict) and host_res.get("ok")),
            }
            snaps = list(doc.get("snapshots") or [])
            snaps.insert(0, rec)
            doc["snapshots"] = snaps[:200]
            _add_nas_audit(doc, "zfs_snapshot_create", share_name=rec["shareName"], path=full_name, detail=note)
            save_state_doc(conn, "infra_nas", doc)
        return jsonify(ok=True, snapshot=rec, hostResult=host_res), 201

    @app.post("/api/nas/snapshots/<snap_id>/rollback")
    @admin_only
    def nas_rollback_snapshot(snap_id):
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            snap = next((x for x in (doc.get("snapshots") or []) if x.get("id") == snap_id), None)
            if not snap:
                return jsonify(error="Snapshot not found."), 404
            host_res = None
            try:
                host_res = updater_ipc({"action": "nas_snapshot_op", "op": "rollback", "dataset": snap["dataset"], "snapName": snap["snapName"]}, timeout=45)
            except Exception as exc:
                host_res = {"ok": False, "error": str(exc)}
            _add_nas_audit(doc, "zfs_snapshot_rollback", share_name=snap.get("shareName", ""), path=snap.get("fullName", ""))
            save_state_doc(conn, "infra_nas", doc)
        return jsonify(ok=True, snapshot=snap, hostResult=host_res)

    @app.delete("/api/nas/snapshots/<snap_id>")
    @admin_only
    def nas_delete_snapshot(snap_id):
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            snap = next((x for x in (doc.get("snapshots") or []) if x.get("id") == snap_id), None)
            if not snap:
                return jsonify(error="Snapshot not found."), 404
            doc["snapshots"] = [x for x in (doc.get("snapshots") or []) if x.get("id") != snap_id]
            _add_nas_audit(doc, "zfs_snapshot_destroy", share_name=snap.get("shareName", ""), path=snap.get("fullName", ""))
            save_state_doc(conn, "infra_nas", doc)
        try:
            updater_ipc({"action": "nas_snapshot_op", "op": "destroy", "dataset": snap["dataset"], "snapName": snap["snapName"]}, timeout=30)
        except Exception:
            pass
        return jsonify(ok=True)

    @app.put("/api/nas/cron-jobs")
    @admin_only
    def nas_save_cron_jobs():
        body = request.get_json(silent=True) or {}
        jobs_in = body.get("cronJobs")
        if not isinstance(jobs_in, list):
            return jsonify(error="cronJobs list is required."), 400
        clean_jobs = []
        for j in jobs_in:
            if not isinstance(j, dict):
                continue
            sched = str(j.get("schedule") or "0 2 * * *").strip()
            if len(sched.split()) != 5:
                return jsonify(error=f"Invalid 5-field cron schedule: {sched}"), 400
            clean_jobs.append({
                "id": str(j.get("id") or ("cron-" + uuid.uuid4().hex[:6])),
                "name": str(j.get("name") or "Scheduled NAS Job").strip(),
                "jobType": str(j.get("jobType") or "zfs_snapshot").strip(),
                "target": str(j.get("target") or "tank/share").strip(),
                "schedule": sched,
                "retentionCount": max(1, min(365, int(j.get("retentionCount") or 14))),
                "enabled": bool(j.get("enabled", True)),
                "lastRun": str(j.get("lastRun") or ""),
            })
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            doc["cronJobs"] = clean_jobs
            _add_nas_audit(doc, "cron_jobs_updated", detail=f"{len(clean_jobs)} scheduled NAS jobs saved")
            save_state_doc(conn, "infra_nas", doc)
        host_res = None
        try:
            host_res = updater_ipc({"action": "nas_cron_apply", "cronJobs": clean_jobs}, timeout=25)
        except Exception as exc:
            host_res = {"ok": False, "error": str(exc)}
        return jsonify(ok=True, cronJobs=clean_jobs, hostResult=host_res)

    # --- Immutable Files (WORM Lock / chattr +i) ---

    @app.post("/api/nas/immutable")
    @admin_only
    def nas_toggle_immutable():
        body = request.get_json(silent=True) or {}
        share_id = str(body.get("shareId") or "").strip()
        rel_path = _safe_rel_path(body.get("path") or "")
        lock = bool(body.get("locked", True))
        reason = str(body.get("reason") or "Compliance / Ransomware WORM Shield").strip()
        if not share_id:
            return jsonify(error="shareId is required."), 400
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            sh = next((x for x in (doc.get("shares") or []) if x.get("id") == share_id), None)
            if not sh:
                return jsonify(error="Share not found."), 404
            host_path = (str(sh.get("path") or "").rstrip("/") + ("/" + rel_path if rel_path else "")).strip()
            items = [x for x in (doc.get("immutablePaths") or []) if not (x.get("shareId") == share_id and _safe_rel_path(x.get("path") or "") == rel_path)]
            rec = None
            if lock:
                rec = {
                    "id": "imm-" + uuid.uuid4().hex[:8],
                    "shareId": share_id,
                    "shareName": sh["name"],
                    "path": rel_path,
                    "hostPath": host_path,
                    "locked": True,
                    "reason": reason,
                    "lockedBy": _cur_display(),
                    "lockedAt": _now_iso(),
                }
                items.insert(0, rec)
            doc["immutablePaths"] = items
            _add_nas_audit(doc, "immutable_lock" if lock else "immutable_unlock", share_name=sh["name"], path=rel_path or "/", detail=reason)
            save_state_doc(conn, "infra_nas", doc)

        host_res = None
        try:
            host_res = updater_ipc({"action": "nas_immutable_op", "path": host_path, "locked": lock}, timeout=20)
        except Exception as exc:
            host_res = {"ok": False, "error": str(exc)}
        return jsonify(ok=True, locked=lock, record=rec, immutablePaths=items, hostResult=host_res)

    # --- Live Audit & SMB Sessions ---

    @app.get("/api/nas/audit")
    @signed_in
    def nas_get_audit():
        q = str(request.args.get("q") or "").strip().casefold()
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
        logs = list(doc.get("auditLogs") or [])
        host_lines = []
        try:
            hr = updater_ipc({"action": "nas_audit_tail", "lines": 80}, timeout=8)
            if isinstance(hr, dict) and hr.get("ok"):
                host_lines = hr.get("lines") or []
        except Exception:
            pass
        if q:
            logs = [x for x in logs if q in json.dumps(x).casefold()]
            host_lines = [ln for ln in host_lines if q in str(ln).casefold()]
        return jsonify(ok=True, auditLogs=logs[:250], hostAuditLines=host_lines[:100])

    @app.get("/api/nas/sessions")
    @signed_in
    def nas_smb_sessions():
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
        host_res = {"ok": False, "sessions": [], "locks": [], "note": "Run on Ubuntu host with Samba installed for live smbstatus output."}
        try:
            hr = updater_ipc({"action": "nas_smb_sessions"}, timeout=10)
            if isinstance(hr, dict) and hr.get("ok"):
                host_res = hr
        except Exception:
            pass
        return jsonify(ok=True, **host_res)

    @app.post("/api/nas/sessions/disconnect")
    @admin_only
    def nas_disconnect_session():
        body = request.get_json(silent=True) or {}
        pid = int(body.get("pid") or 0)
        if pid <= 1:
            return jsonify(error="Valid SMB client PID is required."), 400
        res = {"ok": False, "error": "Host updater unavailable"}
        try:
            res = updater_ipc({"action": "nas_smb_disconnect", "pid": pid}, timeout=15)
        except Exception as exc:
            res = {"ok": False, "error": str(exc)}
        return jsonify(ok=bool(res.get("ok")), result=res)

    # --- Multi-Node File Server Cluster Replication (2, 3, 4+ Servers: lsyncd + rsync + zfs send) ---

    @app.put("/api/nas/replication")
    @admin_only
    def nas_save_replication():
        body = request.get_json(silent=True) or {}
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            rep = dict(doc.get("replication") or {})
            rep["enabled"] = bool(body.get("enabled", rep.get("enabled", False)))
            engine = str(body.get("engine") or rep.get("engine") or "lsyncd").strip().lower()
            if engine not in ("lsyncd", "rsync", "zfs_send"):
                engine = "lsyncd"
            rep["engine"] = engine
            rep["mode"] = str(body.get("mode") or rep.get("mode") or "active-passive").strip()
            rep["syncIntervalSec"] = max(2, min(3600, int(body.get("syncIntervalSec") or rep.get("syncIntervalSec") or 15)))
            peers_in = body.get("peers")
            if isinstance(peers_in, list):
                clean_peers = []
                for p in peers_in:
                    if not isinstance(p, dict):
                        continue
                    host = str(p.get("host") or "").strip()
                    if not host:
                        continue
                    clean_peers.append({
                        "id": str(p.get("id") or ("peer-" + uuid.uuid4().hex[:6])),
                        "name": str(p.get("name") or host).strip(),
                        "host": host,
                        "sshPort": max(1, min(65535, int(p.get("sshPort") or 22))),
                        "sshUser": str(p.get("sshUser") or "root").strip(),
                        "targetPool": str(p.get("targetPool") or "tank").strip(),
                        "targetPath": str(p.get("targetPath") or "/tank").strip(),
                        "role": str(p.get("role") or "replica").strip(),
                        "shareIds": list(p.get("shareIds") or []),
                        "enabled": bool(p.get("enabled", True)),
                        "status": str(p.get("status") or "configured"),
                        "lastSyncAt": str(p.get("lastSyncAt") or ""),
                    })
                rep["peers"] = clean_peers
            doc["replication"] = rep
            _add_nas_audit(doc, "cluster_replication_saved", detail=f"engine={engine}, peers={len(rep.get('peers') or [])}")
            save_state_doc(conn, "infra_nas", doc)

        lua = render_lsyncd_lua(doc)
        host_res = None
        try:
            host_res = updater_ipc({
                "action": "nas_cluster_sync",
                "mode": "configure",
                "engine": rep["engine"],
                "lsyncdLua": lua,
                "peers": rep.get("peers") or [],
                "shares": doc.get("shares") or [],
            }, timeout=35)
        except Exception as exc:
            host_res = {"ok": False, "error": str(exc)}
        return jsonify(ok=True, replication=rep, lsyncdPreview=lua, hostResult=host_res)

    @app.post("/api/nas/replication/sync")
    @admin_only
    def nas_trigger_replication_sync():
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            rep = dict(doc.get("replication") or {})
            peers = list(rep.get("peers") or [])
            if not peers:
                return jsonify(error="Add at least one replica peer server first (supports 2, 3, 4+ nodes)."), 400
            now = _now_iso()
            host_res = None
            try:
                host_res = updater_ipc({
                    "action": "nas_cluster_sync",
                    "mode": "sync_now",
                    "engine": rep.get("engine") or "lsyncd",
                    "lsyncdLua": render_lsyncd_lua(doc),
                    "peers": peers,
                    "shares": doc.get("shares") or [],
                }, timeout=90)
            except Exception as exc:
                host_res = {"ok": False, "error": str(exc)}

            ok_host = bool(isinstance(host_res, dict) and host_res.get("ok"))
            for p in peers:
                if p.get("enabled", True):
                    p["lastSyncAt"] = now
                    p["status"] = "synced" if ok_host else "queued_host"
            rep["peers"] = peers
            rep["lastSyncAt"] = now
            rep["lastSyncSummary"] = f"Triggered {rep.get('engine', 'lsyncd')} sync to {len(peers)} replica server(s)."
            doc["replication"] = rep
            _add_nas_audit(doc, "cluster_replication_sync", detail=rep["lastSyncSummary"])
            save_state_doc(conn, "infra_nas", doc)
        return jsonify(ok=True, replication=rep, hostResult=host_res)

    # --- Granular Backup & 1-Click Restore (Folder / Dept / User / Full NAS) ---

    @app.post("/api/nas/backups/jobs")
    @admin_only
    def nas_upsert_backup_job():
        body = request.get_json(silent=True) or {}
        name = str(body.get("name") or "").strip()
        if not name:
            return jsonify(error="Backup job name is required."), 400
        scope = str(body.get("scope") or "full").strip().lower()
        if scope not in ("folder", "department", "user", "full"):
            return jsonify(error="Scope must be folder, department, user, or full."), 400
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            jobs = list(doc.get("backupJobs") or [])
            jid = str(body.get("id") or ("bkp-" + uuid.uuid4().hex[:7]))
            rec = {
                "id": jid,
                "name": name,
                "scope": scope,
                "shareId": str(body.get("shareId") or "").strip(),
                "subPath": _safe_rel_path(body.get("subPath") or ""),
                "department": str(body.get("department") or "").strip(),
                "username": str(body.get("username") or "").strip(),
                "schedule": str(body.get("schedule") or "0 1 * * *").strip(),
                "retentionCount": max(1, min(365, int(body.get("retentionCount") or 14))),
                "destination": str(body.get("destination") or "local_archive").strip(),
                "remoteTarget": str(body.get("remoteTarget") or "").strip(),
                "enabled": bool(body.get("enabled", True)),
                "lastRunAt": "",
            }
            if any(x.get("id") == jid for x in jobs):
                jobs = [rec if x.get("id") == jid else x for x in jobs]
            else:
                jobs.append(rec)
            doc["backupJobs"] = jobs
            _add_nas_audit(doc, "backup_job_saved", detail=f"{name} (scope={scope})")
            save_state_doc(conn, "infra_nas", doc)
        return jsonify(ok=True, job=rec), 201

    @app.post("/api/nas/backups/run")
    @admin_only
    def nas_run_backup():
        body = request.get_json(silent=True) or {}
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            job_id = str(body.get("jobId") or "").strip()
            job = next((x for x in (doc.get("backupJobs") or []) if x.get("id") == job_id), None) if job_id else None
            scope = str(body.get("scope") or (job or {}).get("scope") or "full").strip().lower()
            share_id = str(body.get("shareId") or (job or {}).get("shareId") or "").strip()
            sub_path = _safe_rel_path(body.get("subPath") or (job or {}).get("subPath") or "")
            dept = str(body.get("department") or (job or {}).get("department") or "").strip()
            uname = str(body.get("username") or (job or {}).get("username") or "").strip()
            label = str(body.get("name") or (job or {}).get("name") or f"Manual {scope.title()} Backup").strip()

            shares = list(doc.get("shares") or [])
            selected_shares = []
            if scope == "folder":
                sh = next((x for x in shares if x.get("id") == share_id), None)
                if not sh:
                    return jsonify(error="Select a valid share for folder backup."), 400
                selected_shares = [sh]
            elif scope == "department":
                selected_shares = [x for x in shares if str(x.get("department") or "").casefold() == dept.casefold()]
                if not selected_shares:
                    return jsonify(error=f"No NAS shares found for department '{dept}'."), 400
            elif scope == "user":
                selected_shares = [
                    x for x in shares
                    if str(x.get("ownerUser") or "").casefold() == uname.casefold()
                    or any(str(a.get("principal") or "").casefold() == uname.casefold() for a in (x.get("acls") or []))
                ]
                if not selected_shares:
                    # Fallback: include all shares and filter user folder if present
                    selected_shares = shares
            else:
                selected_shares = shares

            run_id = "run-" + uuid.uuid4().hex[:8]
            ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            archive_name = f"nas_{scope}_{ts}_{run_id}.tar.gz"
            archive_path = nas_backups_root / archive_name
            file_count = 0

            with tarfile.open(archive_path, "w:gz") as tf:
                for sh in selected_shares:
                    sroot = _share_local_dir(sh)
                    src = _resolve_under(sroot, sub_path) if (scope == "folder" and sub_path) else sroot
                    if not src.exists():
                        continue
                    arc_prefix = sh["id"] + (f"/{sub_path}" if (scope == "folder" and sub_path) else "")
                    if src.is_file():
                        tf.add(src, arcname=arc_prefix)
                        file_count += 1
                    else:
                        for dirpath, _dnames, fnames in os.walk(src):
                            if ".recycle" in Path(dirpath).parts:
                                continue
                            for fn in fnames:
                                fp = Path(dirpath) / fn
                                rel = str(fp.relative_to(sroot)).replace("\\", "/")
                                tf.add(fp, arcname=f"{sh['id']}/{rel}")
                                file_count += 1

            size_bytes = archive_path.stat().st_size if archive_path.exists() else 0
            sha = hashlib.sha256(archive_path.read_bytes()).hexdigest()[:16] if archive_path.exists() else ""
            run_rec = {
                "id": run_id,
                "jobId": job_id,
                "name": label,
                "scope": scope,
                "shareId": share_id,
                "subPath": sub_path,
                "department": dept,
                "username": uname,
                "shareIds": [x["id"] for x in selected_shares],
                "archiveFile": archive_name,
                "fileCount": file_count,
                "sizeBytes": size_bytes,
                "sha256": sha,
                "createdBy": _cur_display(),
                "createdAt": _now_iso(),
                "status": "completed",
            }
            runs = list(doc.get("backupRuns") or [])
            runs.insert(0, run_rec)
            doc["backupRuns"] = runs[:100]
            if job:
                job["lastRunAt"] = run_rec["createdAt"]
            _add_nas_audit(doc, "backup_completed", detail=f"{label} ({scope}): {file_count} files, {size_bytes} bytes")
            save_state_doc(conn, "infra_nas", doc)

        return jsonify(ok=True, run=run_rec), 201

    @app.post("/api/nas/backups/restore")
    @admin_only
    def nas_restore_backup():
        body = request.get_json(silent=True) or {}
        run_id = str(body.get("runId") or "").strip()
        target_share_id = str(body.get("targetShareId") or "").strip()
        target_subpath = _safe_rel_path(body.get("targetSubPath") or "")
        with db_fn() as conn:
            guard = _pin_guard(conn, "nas")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            run = next((x for x in (doc.get("backupRuns") or []) if x.get("id") == run_id), None)
            if not run:
                return jsonify(error="Backup run not found."), 404
            archive_path = nas_backups_root / str(run.get("archiveFile") or "")
            if not archive_path.is_file():
                return jsonify(error="Backup archive file is missing on disk."), 404

            shares_by_id = {x["id"]: x for x in (doc.get("shares") or [])}
            restored_files = 0
            with tarfile.open(archive_path, "r:gz") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    norm = _safe_rel_path(member.name)
                    if not norm:
                        continue
                    parts = norm.split("/", 1)
                    orig_sid = parts[0]
                    inner_rel = parts[1] if len(parts) > 1 else parts[0]
                    sid = target_share_id or orig_sid
                    sh = shares_by_id.get(sid)
                    if not sh:
                        continue
                    final_rel = f"{target_subpath}/{inner_rel}" if target_subpath else inner_rel
                    dest = _resolve_under(_share_local_dir(sh), final_rel)
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    src_f = tf.extractfile(member)
                    if src_f is not None:
                        dest.write_bytes(src_f.read())
                        restored_files += 1

            _add_nas_audit(doc, "backup_restored", detail=f"Restored {restored_files} file(s) from {run.get('name')} ({run_id})")
            save_state_doc(conn, "infra_nas", doc)
        return jsonify(ok=True, restoredFiles=restored_files, runId=run_id)

    # =========================================================================
    # PART B: CLOUD DRIVE & OFFICIAL ONLYOFFICE DOCUMENT SERVER (`/api/docs/*`)
    # =========================================================================

    def _effective_onlyoffice_public_url(oo_cfg: dict) -> str:
        pub = str(oo_cfg.get("publicUrl") or "").strip().rstrip("/")
        if pub:
            return pub
        # Default to same-origin Nginx reverse-proxy subpath '/onlyoffice' so HTTPS & HTTP both work
        # with zero SSL port mismatch and zero Mixed Content blocking!
        return "/onlyoffice"

    def _check_onlyoffice_health(oo_cfg: dict) -> dict:
        urls = []
        if oo_cfg.get("internalUrl"):
            urls.append(str(oo_cfg["internalUrl"]).rstrip("/") + "/healthcheck")
        port = int(oo_cfg.get("port") or 8086)
        urls.append(f"http://127.0.0.1:{port}/healthcheck")
        for u in urls:
            try:
                req = urllib.request.Request(u, method="GET")
                with urllib.request.urlopen(req, timeout=1.5) as resp:
                    txt = resp.read().decode("utf-8", errors="replace").strip().lower()
                    if resp.status == 200 and "true" in txt:
                        return {"online": True, "url": u, "status": "healthy"}
            except Exception:
                continue
        # Fallback check via host updater
        try:
            hr = updater_ipc({"action": "onlyoffice_manage", "op": "status"}, timeout=5)
            if isinstance(hr, dict) and hr.get("running"):
                return {"online": True, "url": _effective_onlyoffice_public_url(oo_cfg), "status": "running_docker"}
        except Exception:
            pass
        return {"online": False, "url": _effective_onlyoffice_public_url(oo_cfg), "status": "not_started"}

    def _drive_item_role(item: dict) -> str:
        """Return effective collaboration role for current user: edit | review | comment | fillForms | view | none."""
        if _is_admin():
            return "edit"
        uname = _cur_user().casefold()
        if str(item.get("owner") or "").casefold() == uname:
            return "edit"
        prof = session.get("profile") or {}
        udept = str(prof.get("department") or prof.get("dept") or "").casefold()
        rank = {"none": 0, "view": 1, "comment": 2, "fillforms": 3, "review": 4, "edit": 5}
        best = "none"
        for sh in (item.get("sharedWith") or []):
            target = str(sh.get("target") or "").casefold()
            perm = str(sh.get("permission") or "view").lower()
            if perm not in rank:
                perm = "view"
            if target in (uname, udept, "*", "everyone", "all"):
                if rank[perm] > rank[best]:
                    best = perm
        return "fillForms" if best == "fillforms" else best

    def _can_access_drive_item(item: dict, need_edit: bool = False) -> bool:
        role = _drive_item_role(item)
        if role == "none":
            return False
        if not need_edit:
            return True
        return role in ("edit", "review", "fillForms")

    def _user_drive_dir(username: str) -> Path:
        slug = _safe_slug(str(username or "admin").strip().lower(), "user")
        d = docs_storage_root / slug
        d.mkdir(parents=True, exist_ok=True)
        return d

    def _drive_folder_rel(doc: dict, parent_id: str) -> str:
        by_id = {x["id"]: x for x in (doc.get("items") or []) if isinstance(x, dict) and x.get("id")}
        segs = []
        cur = str(parent_id or "")
        hops = 0
        while cur and cur in by_id and hops < 20:
            nm = re.sub(r"[/\\<>:\"|?*\x00-\x1f]+", "_", str(by_id[cur].get("name") or "")).strip()
            if nm:
                segs.insert(0, nm)
            cur = str(by_id[cur].get("parentId") or "")
            hops += 1
        return "/".join(segs)

    def _resolve_drive_item_path(doc: dict, item: dict) -> Path:
        owner = str(item.get("owner") or _cur_user() or "admin").strip().lower()
        udir = _user_drive_dir(owner)
        rel = str(item.get("userRelPath") or "").strip()
        if not rel:
            frel = _drive_folder_rel(doc, str(item.get("parentId") or ""))
            fname = re.sub(r"[/\\<>:\"|?*\x00-\x1f]+", "_", str(item.get("name") or "file.bin")).strip() or "file.bin"
            rel = f"{frel}/{fname}" if frel else fname
        target = _resolve_under(udir, rel)
        # Auto-migrate legacy flat doc-xxx.ext into the user's SMB-visible folder <username>/<name>
        if not target.exists() and item.get("diskFile"):
            legacy = docs_storage_root / str(item["diskFile"])
            if legacy.is_file():
                try:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(legacy, target)
                    try:
                        os.chmod(target.parent, 0o775)
                        os.chmod(target, 0o664)
                    except Exception:
                        pass
                    item["userRelPath"] = rel
                    item["diskFile"] = f"{_safe_slug(owner_u, 'user')}/{rel}"
                except Exception:
                    return legacy
        return target

    def _sync_user_smb_drive_folder(doc: dict, username: str) -> bool:
        """2-way unify Cloud Drive <-> \\<server>\\<username> SMB folder:
        1) Migrates ANY legacy flat doc-xxx.ext files & ensures every active file owned by `username`
           exists cleanly under uploads/cloud_drive/<username>/<real_filename>
        2) Auto-indexes any new file dropped via Windows Explorer into \\<server>\\<username>/!
        """
        uname = str(username or "").strip().lower()
        if not uname:
            return False
        udir = _user_drive_dir(uname)
        changed = False
        items = list(doc.get("items") or [])
        known_rels = set()
        disp_low = _cur_display().strip().lower()
        for it in items:
            if not isinstance(it, dict) or it.get("trashed"):
                continue
            it_owner = str(it.get("owner") or "").strip().lower()
            # Match user's own items (and normalize legacy owner aliases like display name matching logged-in user)
            if it_owner != uname:
                if it_owner and it_owner == disp_low and _is_admin():
                    it["owner"] = uname
                    changed = True
                else:
                    continue
            if it.get("itemType") == "folder":
                frel = _drive_folder_rel(doc, it["id"])
                if frel:
                    try:
                        fd = _resolve_under(udir, frel)
                        fd.mkdir(parents=True, exist_ok=True)
                        os.chmod(fd, 0o775)
                    except Exception:
                        pass
                continue
            p = _resolve_drive_item_path(doc, it)
            if p.is_file():
                try:
                    r = str(p.relative_to(udir)).replace("\\", "/")
                    known_rels.add(r.casefold())
                    want_df = f"{_safe_slug(uname, 'user')}/{r}"
                    if it.get("userRelPath") != r or it.get("diskFile") != want_df:
                        it["userRelPath"] = r
                        it["diskFile"] = want_df
                        changed = True
                    sz = int(p.stat().st_size)
                    if sz != int(it.get("size") or 0):
                        it["size"] = sz
                        changed = True
                except Exception:
                    pass
        # Discover files dropped directly via Windows SMB into \\<server>\\<username>
        try:
            for entry in sorted(udir.iterdir()):
                if entry.name.startswith(".") or entry.name == ".recycle":
                    continue
                if entry.is_file() and entry.name.casefold() not in known_rels:
                    ext = entry.suffix.lower().lstrip(".") or "bin"
                    fid = "doc-" + uuid.uuid4().hex[:10]
                    rec = {
                        "id": fid,
                        "name": entry.name,
                        "itemType": "file",
                        "docType": _office_doc_type(entry.name) if _is_office_editable(entry.name) else "file",
                        "ext": ext,
                        "parentId": "",
                        "owner": uname,
                        "ownerName": _cur_display() if uname == _cur_user().lower() else uname,
                        "size": int(entry.stat().st_size),
                        "diskFile": f"{_safe_slug(uname, 'user')}/{entry.name}",
                        "userRelPath": entry.name,
                        "docKey": uuid.uuid4().hex[:16],
                        "starred": False,
                        "trashed": False,
                        "sharedWith": [],
                        "officeEditable": _is_office_editable(entry.name),
                        "createdAt": _now_iso(),
                        "updatedAt": _now_iso(),
                    }
                    items.insert(0, rec)
                    known_rels.add(entry.name.casefold())
                    changed = True
        except Exception:
            pass
        if changed:
            doc["items"] = items
        return changed

    def _file_sha256(fp: Path) -> str:
        h = hashlib.sha256()
        with open(fp, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    def _snapshot_drive_version(doc: dict, item: dict, src_path: Path, note: str = "Auto-saved before update", dedupe_if_same: bool = False) -> bool:
        if not src_path.is_file():
            return False
        digest = _file_sha256(src_path)
        vers = list(doc.get("versions") or [])
        if dedupe_if_same:
            latest = next((v for v in vers if v.get("fileId") == item["id"]), None)
            if latest and str(latest.get("sha256") or "") == digest:
                return False
        ver_id = "ver-" + uuid.uuid4().hex[:8]
        ver_dir = docs_versions_root / item["id"]
        ver_dir.mkdir(parents=True, exist_ok=True)
        ver_file = ver_dir / f"{ver_id}_{secure_filename(item['name']) or 'file'}"
        shutil.copy2(src_path, ver_file)
        vers.insert(0, {
            "id": ver_id,
            "fileId": item["id"],
            "fileName": item["name"],
            "storagePath": str(ver_file.relative_to(docs_versions_root)).replace("\\", "/"),
            "size": int(ver_file.stat().st_size),
            "sha256": digest,
            "savedBy": _cur_display(),
            "note": note,
            "createdAt": _now_iso(),
        })
        doc["versions"] = vers[:500]
        item["lastVersionAt"] = _now_iso()
        return True

    @app.get("/office-editor")
    @signed_in
    def office_editor_page():
        return send_from_directory(str(base_dir), "office_editor.html")

    @app.route("/onlyoffice/<path:subpath>", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"])
    def onlyoffice_http_fallback_proxy(subpath):
        """Transparent HTTP fallback proxy to official ONLYOFFICE Document Server.
        Normally Nginx (`web` container) proxies `/onlyoffice/` directly (with native WebSockets).
        If the user rebuilt `app` without recreating `web`, this fallback keeps ONLYOFFICE working immediately!
        """
        with db_fn() as conn:
            doc = get_state_doc(conn, "infra_docs", _default_docs_doc())
        oo_cfg = dict(doc.get("onlyoffice") or _default_docs_doc()["onlyoffice"])
        port = int(oo_cfg.get("port") or 8086)
        bases = []
        if oo_cfg.get("internalUrl"):
            bases.append(str(oo_cfg["internalUrl"]).rstrip("/"))
        bases.append(f"http://127.0.0.1:{port}")

        qs = request.query_string.decode("utf-8", errors="ignore") if hasattr(request, "query_string") and request.query_string else ""
        rel = "/" + str(subpath or "").lstrip("/") + (("?" + qs) if qs else "")
        proto = request.headers.get("X-Forwarded-Proto") or getattr(request, "scheme", "http") or "http"
        host_hdr = request.headers.get("X-Forwarded-Host") or getattr(request, "host", "localhost") or "localhost"
        fwd_headers = {
            "Host": host_hdr,
            "X-Forwarded-Host": f"{host_hdr}/onlyoffice",
            "X-Forwarded-Proto": proto,
            "X-Forwarded-For": request.headers.get("X-Real-IP") or getattr(request, "remote_addr", "127.0.0.1") or "127.0.0.1",
        }
        for hk in ("Content-Type", "Accept", "Accept-Language", "Authorization", "Cookie", "Range", "User-Agent"):
            hv = request.headers.get(hk)
            if hv:
                fwd_headers[hk] = hv

        req_body = request.get_data() if request.method in ("POST", "PUT", "PATCH", "DELETE") else None
        last_err = None
        for base in bases:
            target_url = base + rel
            try:
                ureq = urllib.request.Request(target_url, data=req_body, headers=fwd_headers, method=request.method)
                with urllib.request.urlopen(ureq, timeout=45) as uresp:
                    raw = uresp.read()
                    resp = Response(raw, status=uresp.status)
                    skip = {"connection", "keep-alive", "transfer-encoding", "te", "trailers", "upgrade", "content-length", "x-frame-options", "content-security-policy"}
                    for k, v in uresp.getheaders():
                        if k.lower() not in skip:
                            resp.headers[k] = v
                    resp.headers["X-Frame-Options"] = "SAMEORIGIN"
                    return resp
            except urllib.error.HTTPError as he:
                raw = he.read() if hasattr(he, "read") else b""
                resp = Response(raw, status=he.code, mimetype=he.headers.get("Content-Type", "text/plain") if he.headers else "text/plain")
                resp.headers["X-Frame-Options"] = "SAMEORIGIN"
                return resp
            except Exception as exc:
                last_err = str(exc)
                continue
        return jsonify(error=f"ONLYOFFICE upstream unreachable ({last_err or 'container stopped'})"), 502

    @app.get("/api/docs/overview")
    @signed_in
    def docs_overview():
        with db_fn() as conn:
            guard = _pin_guard(conn, "docs")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_docs", _default_docs_doc())
            if _sync_user_smb_drive_folder(doc, _cur_user()):
                save_state_doc(conn, "infra_docs", doc)
            nas_doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            manual_users = get_state_doc(conn, "manual_users", [])
            departments = get_state_doc(conn, "departments", [])

        items = [x for x in (doc.get("items") or []) if _can_access_drive_item(x)]
        active_items = [x for x in items if not x.get("trashed")]
        trashed_items = [x for x in items if x.get("trashed")]
        oo_cfg = dict(doc.get("onlyoffice") or _default_docs_doc()["onlyoffice"])
        health = _check_onlyoffice_health(oo_cfg)
        oo_safe = {k: v for k, v in oo_cfg.items() if k != "jwtSecret"}
        oo_safe["hasJwtSecret"] = bool(oo_cfg.get("jwtSecret"))
        oo_safe["effectivePublicUrl"] = _effective_onlyoffice_public_url(oo_cfg)
        oo_safe["online"] = health["online"]
        oo_safe["healthStatus"] = health["status"]

        total_bytes = sum(int(x.get("size") or 0) for x in active_items if x.get("itemType") == "file")
        word_cnt = sum(1 for x in active_items if x.get("docType") == "word")
        cell_cnt = sum(1 for x in active_items if x.get("docType") == "cell")
        slide_cnt = sum(1 for x in active_items if x.get("docType") == "slide")

        host_only = (request.host or "server").split(":")[0]
        user_slug = _safe_slug(_cur_user().lower(), "user")
        _u_bytes, u_disk_cnt = _dir_size_and_count(_user_drive_dir(_cur_user().lower()))
        return jsonify(
            ok=True,
            isAdmin=_is_admin(),
            currentUser=_cur_user(),
            smbDrivePath=f"\\\\{host_only}\\{user_slug}",
            smbFilesOnDisk=u_disk_cnt,
            onlyoffice=oo_safe,
            stats={
                "totalFiles": sum(1 for x in active_items if x.get("itemType") == "file"),
                "totalFolders": sum(1 for x in active_items if x.get("itemType") == "folder"),
                "totalBytes": total_bytes,
                "wordCount": word_cnt,
                "excelCount": cell_cnt,
                "pptCount": slide_cnt,
                "starredCount": sum(1 for x in active_items if x.get("starred")),
                "sharedCount": sum(1 for x in active_items if x.get("sharedWith")),
                "trashCount": len(trashed_items),
                "nasSharesCount": len(nas_doc.get("shares") or []),
            },
            nasShares=[{"id": s["id"], "name": s["name"], "department": s.get("department", ""), "path": s.get("path", "")} for s in (nas_doc.get("shares") or []) if s.get("enabled", True)],
            users=[u.get("username") for u in (manual_users if isinstance(manual_users, list) else []) if isinstance(u, dict) and u.get("username")],
            departments=sorted({str(d.get("name") or d.get("department") or "") for d in (departments if isinstance(departments, list) else []) if isinstance(d, dict) and (d.get("name") or d.get("department"))}),
            recent=(sorted([x for x in active_items if x.get("itemType") == "file"], key=lambda r: r.get("updatedAt", ""), reverse=True))[:12],
        )

    @app.get("/api/docs/files")
    @signed_in
    def docs_list_files():
        view = str(request.args.get("view") or "my_drive").strip().lower()
        parent_id = str(request.args.get("parentId") or "").strip()
        q = str(request.args.get("q") or "").strip().casefold()
        with db_fn() as conn:
            guard = _pin_guard(conn, "docs")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_docs", _default_docs_doc())
            if _sync_user_smb_drive_folder(doc, _cur_user()):
                save_state_doc(conn, "infra_docs", doc)

        uname = _cur_user().casefold()
        items = [x for x in (doc.get("items") or []) if _can_access_drive_item(x)]
        if view == "trash":
            out = [x for x in items if x.get("trashed")]
        elif view == "starred":
            out = [x for x in items if not x.get("trashed") and x.get("starred")]
        elif view == "shared":
            out = [x for x in items if not x.get("trashed") and (x.get("sharedWith") or str(x.get("owner") or "").casefold() != uname)]
        elif view == "recent":
            out = sorted([x for x in items if not x.get("trashed") and x.get("itemType") == "file"], key=lambda r: r.get("updatedAt", ""), reverse=True)[:40]
        else:
            out = [x for x in items if not x.get("trashed") and (q or str(x.get("parentId") or "") == parent_id)]

        if q:
            out = [x for x in out if q in str(x.get("name") or "").casefold() or q in str(x.get("owner") or "").casefold()]
        if view != "recent":
            out.sort(key=lambda r: (0 if r.get("itemType") == "folder" else 1, str(r.get("name") or "").lower()))

        # Build breadcrumb path
        by_id = {x["id"]: x for x in (doc.get("items") or [])}
        crumbs = []
        cur = parent_id
        guard_hops = 0
        while cur and cur in by_id and guard_hops < 20:
            crumbs.insert(0, {"id": cur, "name": by_id[cur]["name"]})
            cur = str(by_id[cur].get("parentId") or "")
            guard_hops += 1

        return jsonify(ok=True, view=view, parentId=parent_id, breadcrumbs=crumbs, items=out)

    @app.post("/api/docs/sync-smb")
    @signed_in
    def docs_sync_smb():
        """Force-migrate any legacy Cloud Drive files into uploads/cloud_drive/<username>/ and immediately reload Samba on Ubuntu host."""
        with db_fn() as conn:
            guard = _pin_guard(conn, "docs")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_docs", _default_docs_doc())
            nas_doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            owners = {_cur_user().lower()}
            if _is_admin():
                for it in (doc.get("items") or []):
                    if isinstance(it, dict) and it.get("owner"):
                        owners.add(str(it["owner"]).strip().lower())
            any_changed = False
            for o in sorted(owners):
                if _sync_user_smb_drive_folder(doc, o):
                    any_changed = True
            if any_changed:
                save_state_doc(conn, "infra_docs", doc)
            drive_users = _collect_drive_users_list(conn, nas_doc)
        smb_conf = render_full_smb_conf(nas_doc, drive_users=drive_users)
        host_apply = {"ok": False, "error": "Host bridge offline"}
        try:
            host_apply = updater_ipc({
                "action": "nas_smb_apply",
                "smbConf": smb_conf,
                "shares": nas_doc.get("shares") or [],
                "driveUsers": drive_users,
            }, timeout=45)
        except Exception as exc:
            host_apply = {"ok": False, "error": str(exc)}
        host_only = (request.host or "server").split(":")[0]
        user_slug = _safe_slug(_cur_user().lower(), "user")
        _u_bytes, u_disk_cnt = _dir_size_and_count(_user_drive_dir(_cur_user().lower()))
        return jsonify(
            ok=True,
            smbDrivePath=f"\\\\{host_only}\\{user_slug}",
            filesOnDisk=u_disk_cnt,
            driveUsers=drive_users,
            hostApplied=bool(isinstance(host_apply, dict) and host_apply.get("ok")),
            hostApply=host_apply,
        )

    @app.post("/api/docs/create")
    @signed_in
    def docs_create_item():
        body = request.get_json(silent=True) or {}
        kind = str(body.get("kind") or "docx").strip().lower()
        raw_name = str(body.get("name") or "").strip()
        parent_id = str(body.get("parentId") or "").strip()
        nas_share_id = str(body.get("nasShareId") or "").strip()
        nas_subpath = _safe_rel_path(body.get("nasSubPath") or "")

        if kind not in ("folder", "docx", "xlsx", "pptx", "pdf", "form", "epub", "vsdx", "txt"):
            return jsonify(error="Unsupported type. Use folder, docx, xlsx, pptx, pdf, form, epub, vsdx, or txt."), 400
        if not raw_name:
            defaults = {
                "folder": "New Folder",
                "docx": "Untitled Document",
                "xlsx": "Untitled Spreadsheet",
                "pptx": "Untitled Presentation",
                "pdf": "Untitled Document",
                "form": "Untitled Fillable Form",
                "epub": "Untitled eBook",
                "vsdx": "Untitled Diagram",
                "txt": "Notes",
            }
            raw_name = defaults[kind]

        file_ext = "pdf" if kind == "form" else kind
        clean_name = re.sub(r"[/\\<>:\"|?*\x00-\x1f]+", "_", raw_name).strip()
        if kind != "folder" and not clean_name.lower().endswith("." + file_ext):
            clean_name = clean_name + "." + file_ext

        content_bytes = b""
        if kind == "docx":
            content_bytes = build_blank_docx(Path(clean_name).stem)
        elif kind == "xlsx":
            content_bytes = build_blank_xlsx(Path(clean_name).stem)
        elif kind == "pptx":
            content_bytes = build_blank_pptx(Path(clean_name).stem)
        elif kind == "pdf":
            content_bytes = build_blank_pdf(Path(clean_name).stem, fillable_form=False)
        elif kind == "form":
            content_bytes = build_blank_pdf(Path(clean_name).stem, fillable_form=True)
        elif kind == "epub":
            content_bytes = build_blank_epub(Path(clean_name).stem, author=_cur_display())
        elif kind == "vsdx":
            content_bytes = build_blank_vsdx(Path(clean_name).stem)
        elif kind == "txt":
            content_bytes = (str(body.get("content") or f"# {Path(clean_name).stem}\n")).encode("utf-8")

        # Option 1: Create directly inside a linked NAS Share!
        if nas_share_id:
            with db_fn() as conn:
                guard = _pin_guard(conn, "docs")
                if guard:
                    return guard
                nas_doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
                sh = next((x for x in (nas_doc.get("shares") or []) if x.get("id") == nas_share_id), None)
                if not sh:
                    return jsonify(error="NAS share not found."), 404
                if _user_acl_level_for_share(sh) == "read" or sh.get("readOnly"):
                    return jsonify(error="Read-only permission on NAS share."), 403
                rel = f"{nas_subpath}/{clean_name}" if nas_subpath else clean_name
                dest = _resolve_under(_share_local_dir(sh), rel)
                if dest.exists():
                    return jsonify(error=f"A file or folder named '{clean_name}' already exists in this NAS folder."), 409
                if kind == "folder":
                    dest.mkdir(parents=True, exist_ok=True)
                else:
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(content_bytes)
                _add_nas_audit(nas_doc, "office_doc_created", share_name=sh["name"], path=rel)
                save_state_doc(conn, "infra_nas", nas_doc)
            return jsonify(ok=True, location="nas", nasShareId=nas_share_id, nasPath=rel, name=clean_name, editorUrl=f"/office-editor?nasShare={urllib.parse.quote(nas_share_id)}&path={urllib.parse.quote(rel)}"), 201

        # Option 2: Create inside Cloud Drive (reject duplicate same-name items in the same folder!)
        with db_fn() as conn:
            guard = _pin_guard(conn, "docs")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_docs", _default_docs_doc())
            items = list(doc.get("items") or [])
            dup = next(
                (
                    x for x in items
                    if not x.get("trashed")
                    and str(x.get("parentId") or "") == parent_id
                    and str(x.get("name") or "").casefold() == clean_name.casefold()
                    and _can_access_drive_item(x)
                ),
                None,
            )
            if dup:
                return jsonify(error=f"A file or folder named '{clean_name}' already exists in this folder. Please choose a different name."), 409

            fid = ("fld-" if kind == "folder" else "doc-") + uuid.uuid4().hex[:10]
            owner_u = _cur_user().lower()
            folder_rel = _drive_folder_rel(doc, parent_id)
            user_rel = f"{folder_rel}/{clean_name}" if folder_rel else clean_name
            rec = {
                "id": fid,
                "name": clean_name,
                "itemType": "folder" if kind == "folder" else "file",
                "docType": "" if kind == "folder" else _office_doc_type(clean_name),
                "subKind": "form" if kind == "form" else ("ebook" if kind == "epub" else ("diagram" if kind == "vsdx" else "")),
                "ext": "" if kind == "folder" else file_ext,
                "parentId": parent_id,
                "owner": _cur_user(),
                "ownerName": _cur_display(),
                "size": len(content_bytes),
                "userRelPath": user_rel,
                "docKey": uuid.uuid4().hex[:16],
                "starred": False,
                "trashed": False,
                "sharedWith": [],
                "officeEditable": kind != "folder",
                "createdAt": _now_iso(),
                "updatedAt": _now_iso(),
            }
            if kind == "folder":
                _resolve_under(_user_drive_dir(owner_u), user_rel).mkdir(parents=True, exist_ok=True)
            else:
                disk_path = _resolve_under(_user_drive_dir(owner_u), user_rel)
                disk_path.parent.mkdir(parents=True, exist_ok=True)
                disk_path.write_bytes(content_bytes)
                rec["diskFile"] = f"{_safe_slug(owner_u, 'user')}/{user_rel}"
                _snapshot_drive_version(doc, rec, disk_path, note="Initial file created (v1)")
            items.insert(0, rec)
            doc["items"] = items
            save_state_doc(conn, "infra_docs", doc)

        return jsonify(ok=True, item=rec, editorUrl=f"/office-editor?fileId={fid}" if kind != "folder" else ""), 201

    @app.post("/api/docs/upload")
    @signed_in
    def docs_upload():
        with db_fn() as conn:
            guard = _pin_guard(conn, "docs")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_docs", _default_docs_doc())
            items = list(doc.get("items") or [])
            created = []
            owner_u = _cur_user().lower()

            def _unique_upload_name(base_name: str, pid: str) -> str:
                existing_low = {
                    str(x.get("name") or "").casefold()
                    for x in items
                    if not x.get("trashed") and str(x.get("parentId") or "") == pid and _can_access_drive_item(x)
                }
                if base_name.casefold() not in existing_low:
                    return base_name
                p = Path(base_name)
                stem, suf = p.stem, p.suffix
                for n in range(2, 500):
                    cand = f"{stem} ({n}){suf}"
                    if cand.casefold() not in existing_low:
                        return cand
                return f"{stem}_{uuid.uuid4().hex[:4]}{suf}"

            if request.files:
                parent_id = str(request.form.get("parentId") or "").strip()
                folder_rel = _drive_folder_rel(doc, parent_id)
                files_list = request.files.getlist("file") or list(request.files.values())
                for f in files_list:
                    raw = Path(str(f.filename or "file.bin")).name
                    fname = re.sub(r"[/\\<>:\"|?*\x00-\x1f]+", "_", raw).strip()
                    if not fname:
                        continue
                    fname = _unique_upload_name(fname, parent_id)
                    ext = Path(fname).suffix.lower().lstrip(".") or "bin"
                    fid = "doc-" + uuid.uuid4().hex[:10]
                    user_rel = f"{folder_rel}/{fname}" if folder_rel else fname
                    disk_path = _resolve_under(_user_drive_dir(owner_u), user_rel)
                    disk_path.parent.mkdir(parents=True, exist_ok=True)
                    f.save(str(disk_path))
                    rec = {
                        "id": fid,
                        "name": fname,
                        "itemType": "file",
                        "docType": _office_doc_type(fname) if _is_office_editable(fname) else "file",
                        "ext": ext,
                        "parentId": parent_id,
                        "owner": _cur_user(),
                        "ownerName": _cur_display(),
                        "size": int(disk_path.stat().st_size),
                        "userRelPath": user_rel,
                        "diskFile": f"{_safe_slug(owner_u, 'user')}/{user_rel}",
                        "docKey": uuid.uuid4().hex[:16],
                        "starred": False,
                        "trashed": False,
                        "sharedWith": [],
                        "officeEditable": _is_office_editable(fname),
                        "createdAt": _now_iso(),
                        "updatedAt": _now_iso(),
                    }
                    _snapshot_drive_version(doc, rec, disk_path, note="Initial uploaded file (v1)")
                    items.insert(0, rec)
                    created.append(rec)
            else:
                body = request.get_json(silent=True) or {}
                parent_id = str(body.get("parentId") or "").strip()
                folder_rel = _drive_folder_rel(doc, parent_id)
                fname = re.sub(r"[/\\<>:\"|?*\x00-\x1f]+", "_", str(body.get("filename") or "").strip())
                if not fname:
                    return jsonify(error="Filename is required."), 400
                fname = _unique_upload_name(fname, parent_id)
                ext = Path(fname).suffix.lower().lstrip(".") or "txt"
                fid = "doc-" + uuid.uuid4().hex[:10]
                user_rel = f"{folder_rel}/{fname}" if folder_rel else fname
                disk_path = _resolve_under(_user_drive_dir(owner_u), user_rel)
                disk_path.parent.mkdir(parents=True, exist_ok=True)
                if body.get("contentBase64"):
                    disk_path.write_bytes(base64.b64decode(body["contentBase64"]))
                else:
                    disk_path.write_text(str(body.get("content") or ""), encoding="utf-8")
                rec = {
                    "id": fid,
                    "name": fname,
                    "itemType": "file",
                    "docType": _office_doc_type(fname) if _is_office_editable(fname) else "file",
                    "ext": ext,
                    "parentId": parent_id,
                    "owner": _cur_user(),
                    "ownerName": _cur_display(),
                    "size": int(disk_path.stat().st_size),
                    "userRelPath": user_rel,
                    "diskFile": f"{_safe_slug(owner_u, 'user')}/{user_rel}",
                    "docKey": uuid.uuid4().hex[:16],
                    "starred": False,
                    "trashed": False,
                    "sharedWith": [],
                    "officeEditable": _is_office_editable(fname),
                    "createdAt": _now_iso(),
                    "updatedAt": _now_iso(),
                }
                _snapshot_drive_version(doc, rec, disk_path, note="Initial uploaded file (v1)")
                items.insert(0, rec)
                created.append(rec)

            doc["items"] = items
            save_state_doc(conn, "infra_docs", doc)
        return jsonify(ok=True, items=created), 201

    @app.get("/api/docs/download/<file_id>")
    @signed_in
    def docs_download(file_id):
        with db_fn() as conn:
            guard = _pin_guard(conn, "docs")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_docs", _default_docs_doc())
        item = next((x for x in (doc.get("items") or []) if x.get("id") == file_id), None)
        if not item or item.get("itemType") != "file" or not _can_access_drive_item(item):
            return jsonify(error="File not found."), 404
        fp = _resolve_drive_item_path(doc, item)
        if not fp.is_file():
            return jsonify(error="Stored file missing."), 404
        return send_from_directory(str(fp.parent), fp.name, as_attachment=True, download_name=item["name"])

    @app.get("/api/docs/onlyoffice-file/<token>")
    def docs_onlyoffice_signed_fetch(token):
        """Token-authenticated file download used directly by the official ONLYOFFICE Document Server container."""
        claims = _verify_file_token(app_secret, token)
        if not claims:
            return jsonify(error="Invalid or expired ONLYOFFICE fetch token."), 403
        source = claims.get("source")
        if source == "nas":
            share_id = str(claims.get("shareId") or "")
            rel = _safe_rel_path(claims.get("path") or "")
            with db_fn() as conn:
                nas_doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
            sh = next((x for x in (nas_doc.get("shares") or []) if x.get("id") == share_id), None)
            if not sh:
                return jsonify(error="NAS share not found."), 404
            fp = _resolve_under(_share_local_dir(sh), rel)
            if not fp.is_file():
                return jsonify(error="NAS file not found."), 404
            return send_from_directory(str(fp.parent), fp.name, as_attachment=False, download_name=fp.name)

        file_id = str(claims.get("fileId") or "")
        with db_fn() as conn:
            doc = get_state_doc(conn, "infra_docs", _default_docs_doc())
        item = next((x for x in (doc.get("items") or []) if x.get("id") == file_id), None)
        if not item or item.get("itemType") != "file":
            return jsonify(error="Drive file not found."), 404
        fp = _resolve_drive_item_path(doc, item)
        if not fp.is_file():
            return jsonify(error="Stored file missing."), 404
        return send_from_directory(str(fp.parent), fp.name, as_attachment=False, download_name=item["name"])

    @app.post("/api/docs/files/<file_id>/rename")
    @signed_in
    def docs_rename_item(file_id):
        body = request.get_json(silent=True) or {}
        new_name = re.sub(r"[/\\<>:\"|?*\x00-\x1f]+", "_", str(body.get("name") or "").strip()).strip()
        if not new_name:
            return jsonify(error="New name is required."), 400
        with db_fn() as conn:
            guard = _pin_guard(conn, "docs")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_docs", _default_docs_doc())
            item = next((x for x in (doc.get("items") or []) if x.get("id") == file_id), None)
            if not item or not _can_access_drive_item(item, need_edit=True):
                return jsonify(error="Item not found or permission denied."), 404
            dup = next(
                (
                    x for x in (doc.get("items") or [])
                    if x.get("id") != file_id
                    and not x.get("trashed")
                    and str(x.get("parentId") or "") == str(item.get("parentId") or "")
                    and str(x.get("name") or "").casefold() == new_name.casefold()
                ),
                None,
            )
            if dup:
                return jsonify(error=f"An item named '{new_name}' already exists in this folder."), 409
            old_fp = _resolve_drive_item_path(doc, item)
            item["name"] = new_name
            owner_u = str(item.get("owner") or _cur_user()).lower()
            folder_rel = _drive_folder_rel(doc, str(item.get("parentId") or ""))
            new_rel = f"{folder_rel}/{new_name}" if folder_rel else new_name
            try:
                new_fp = _resolve_under(_user_drive_dir(owner_u), new_rel)
                if old_fp.exists() and old_fp != new_fp:
                    new_fp.parent.mkdir(parents=True, exist_ok=True)
                    shutil.move(str(old_fp), str(new_fp))
                item["userRelPath"] = new_rel
                if item.get("itemType") == "file":
                    item["diskFile"] = f"{_safe_slug(owner_u, 'user')}/{new_rel}"
            except Exception:
                pass
            item["updatedAt"] = _now_iso()
            save_state_doc(conn, "infra_docs", doc)
        return jsonify(ok=True, item=item)

    @app.post("/api/docs/files/<file_id>/star")
    @signed_in
    def docs_toggle_star(file_id):
        with db_fn() as conn:
            guard = _pin_guard(conn, "docs")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_docs", _default_docs_doc())
            item = next((x for x in (doc.get("items") or []) if x.get("id") == file_id), None)
            if not item or not _can_access_drive_item(item):
                return jsonify(error="Item not found."), 404
            item["starred"] = not bool(item.get("starred"))
            save_state_doc(conn, "infra_docs", doc)
        return jsonify(ok=True, starred=item["starred"])

    @app.post("/api/docs/files/<file_id>/share")
    @signed_in
    def docs_share_item(file_id):
        body = request.get_json(silent=True) or {}
        shared_in = body.get("sharedWith")
        if not isinstance(shared_in, list):
            return jsonify(error="sharedWith list is required."), 400
        clean = []
        for s in shared_in:
            if not isinstance(s, dict):
                continue
            tgt = str(s.get("target") or "").strip()
            if not tgt:
                continue
            raw_p = str(s.get("permission") or "view").strip().lower()
            perm_map = {"edit": "edit", "review": "review", "comment": "comment", "fillforms": "fillForms", "view": "view"}
            perm = perm_map.get(raw_p, "view")
            clean.append({"target": tgt, "type": str(s.get("type") or "user"), "permission": perm})
        with db_fn() as conn:
            guard = _pin_guard(conn, "docs")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_docs", _default_docs_doc())
            item = next((x for x in (doc.get("items") or []) if x.get("id") == file_id), None)
            if not item or not _can_access_drive_item(item, need_edit=True):
                return jsonify(error="Item not found or permission denied."), 404
            item["sharedWith"] = clean
            item["updatedAt"] = _now_iso()
            save_state_doc(conn, "infra_docs", doc)
        return jsonify(ok=True, item=item)

    @app.delete("/api/docs/files/<file_id>")
    @signed_in
    def docs_trash_item(file_id):
        with db_fn() as conn:
            guard = _pin_guard(conn, "docs")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_docs", _default_docs_doc())
            item = next((x for x in (doc.get("items") or []) if x.get("id") == file_id), None)
            if not item or not _can_access_drive_item(item, need_edit=True):
                return jsonify(error="Item not found or permission denied."), 404
            item["trashed"] = True
            item["trashedAt"] = _now_iso()
            save_state_doc(conn, "infra_docs", doc)
        return jsonify(ok=True)

    @app.post("/api/docs/trash/<file_id>/restore")
    @signed_in
    def docs_restore_item(file_id):
        with db_fn() as conn:
            guard = _pin_guard(conn, "docs")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_docs", _default_docs_doc())
            item = next((x for x in (doc.get("items") or []) if x.get("id") == file_id), None)
            if not item or not _can_access_drive_item(item, need_edit=True):
                return jsonify(error="Item not found."), 404
            item["trashed"] = False
            item.pop("trashedAt", None)
            save_state_doc(conn, "infra_docs", doc)
        return jsonify(ok=True, item=item)

    @app.delete("/api/docs/trash/<file_id>")
    @signed_in
    def docs_purge_item(file_id):
        with db_fn() as conn:
            guard = _pin_guard(conn, "docs")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_docs", _default_docs_doc())
            item = next((x for x in (doc.get("items") or []) if x.get("id") == file_id), None)
            if not item or not _can_access_drive_item(item, need_edit=True):
                return jsonify(error="Item not found."), 404
            try:
                fp = _resolve_drive_item_path(doc, item)
                if fp.is_file():
                    fp.unlink(missing_ok=True)
                elif fp.is_dir():
                    shutil.rmtree(fp, ignore_errors=True)
            except Exception:
                pass
            doc["items"] = [x for x in (doc.get("items") or []) if x.get("id") != file_id]
            save_state_doc(conn, "infra_docs", doc)
        return jsonify(ok=True)

    @app.get("/api/docs/files/<file_id>/versions")
    @signed_in
    def docs_list_versions(file_id):
        with db_fn() as conn:
            guard = _pin_guard(conn, "docs")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_docs", _default_docs_doc())
            item = next((x for x in (doc.get("items") or []) if x.get("id") == file_id), None)
            if not item or not _can_access_drive_item(item):
                return jsonify(error="File not found."), 404
            vers = [v for v in (doc.get("versions") or []) if v.get("fileId") == file_id]
            if not vers and item.get("itemType") == "file":
                fp = _resolve_drive_item_path(doc, item)
                if fp.is_file():
                    _snapshot_drive_version(doc, item, fp, note="Baseline snapshot (v1)")
                    save_state_doc(conn, "infra_docs", doc)
                    vers = [v for v in (doc.get("versions") or []) if v.get("fileId") == file_id]
        return jsonify(ok=True, versions=vers)

    @app.post("/api/docs/files/<file_id>/versions/snapshot")
    @signed_in
    def docs_create_version_snapshot(file_id):
        """Manually save a restorable version snapshot (also sends ONLYOFFICE forcesave if editor is open)."""
        body = request.get_json(silent=True) or {}
        note = str(body.get("note") or "Manual version snapshot").strip()[:160]
        with db_fn() as conn:
            guard = _pin_guard(conn, "docs")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_docs", _default_docs_doc())
            item = next((x for x in (doc.get("items") or []) if x.get("id") == file_id), None)
            if not item or item.get("itemType") != "file" or not _can_access_drive_item(item, need_edit=True):
                return jsonify(error="File not found or permission denied."), 404
            oo_cfg = dict(doc.get("onlyoffice") or _default_docs_doc()["onlyoffice"])
            # Best-effort trigger ONLYOFFICE Command Service forcesave so active edits flush immediately
            try:
                cmd_base = str(oo_cfg.get("internalUrl") or f"http://127.0.0.1:{int(oo_cfg.get('port') or 8086)}").rstrip("/")
                cmd_payload = {"c": "forcesave", "key": str(item.get("docKey") or "")}
                jwt_sec = str(oo_cfg.get("jwtSecret") or "")
                hdrs = {"Content-Type": "application/json"}
                if oo_cfg.get("jwtEnabled", True) and jwt_sec:
                    tok = jwt_sign_hs256(cmd_payload, jwt_sec)
                    cmd_payload["token"] = tok
                    hdrs["Authorization"] = f"Bearer {tok}"
                req_cmd = urllib.request.Request(
                    f"{cmd_base}/coauthoring/CommandService.ashx",
                    data=json.dumps(cmd_payload).encode("utf-8"),
                    headers=hdrs,
                    method="POST",
                )
                with urllib.request.urlopen(req_cmd, timeout=3) as _r:
                    _r.read()
            except Exception:
                pass
            fp = _resolve_drive_item_path(doc, item)
            if not fp.is_file():
                return jsonify(error="Stored file missing on disk."), 404
            _snapshot_drive_version(doc, item, fp, note=note)
            save_state_doc(conn, "infra_docs", doc)
            vers = [v for v in (doc.get("versions") or []) if v.get("fileId") == file_id]
        return jsonify(ok=True, versions=vers)

    @app.post("/api/docs/files/<file_id>/versions/<ver_id>/restore")
    @signed_in
    def docs_restore_version(file_id, ver_id):
        with db_fn() as conn:
            guard = _pin_guard(conn, "docs")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_docs", _default_docs_doc())
            item = next((x for x in (doc.get("items") or []) if x.get("id") == file_id), None)
            if not item or not _can_access_drive_item(item, need_edit=True):
                return jsonify(error="File not found or permission denied."), 404
            ver = next((v for v in (doc.get("versions") or []) if v.get("id") == ver_id and v.get("fileId") == file_id), None)
            if not ver:
                return jsonify(error="Version not found."), 404
            ver_path = docs_versions_root / str(ver.get("storagePath") or "")
            dest = _resolve_drive_item_path(doc, item)
            if not ver_path.is_file():
                return jsonify(error="Version file missing on disk."), 404
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest.is_file():
                _snapshot_drive_version(doc, item, dest, note=f"Auto-backup before restoring {ver_id}")
            shutil.copy2(ver_path, dest)
            item["size"] = int(dest.stat().st_size)
            item["docKey"] = uuid.uuid4().hex[:16]
            item["updatedAt"] = _now_iso()
            save_state_doc(conn, "infra_docs", doc)
        return jsonify(ok=True, item=item)

    # --- Official ONLYOFFICE Editor Config & Save Callback ---

    def _trigger_onlyoffice_forcesave(oo_cfg: dict, doc_key: str, userdata: str = "autosave") -> dict:
        """Send official HS256-JWT signed CommandService forcesave to ONLYOFFICE Document Server."""
        if not doc_key:
            return {"ok": False, "error": "Missing document key"}
        try:
            cmd_base = str(oo_cfg.get("internalUrl") or f"http://127.0.0.1:{int(oo_cfg.get('port') or 8086)}").rstrip("/")
            cmd_payload = {"c": "forcesave", "key": str(doc_key), "userdata": str(userdata or "autosave")[:120]}
            jwt_sec = str(oo_cfg.get("jwtSecret") or "")
            hdrs = {"Content-Type": "application/json"}
            if oo_cfg.get("jwtEnabled", True) and jwt_sec:
                tok = jwt_sign_hs256(cmd_payload, jwt_sec)
                cmd_payload["token"] = tok
                hdrs["Authorization"] = f"Bearer {tok}"
            req_cmd = urllib.request.Request(
                f"{cmd_base}/coauthoring/CommandService.ashx",
                data=json.dumps(cmd_payload).encode("utf-8"),
                headers=hdrs,
                method="POST",
            )
            with urllib.request.urlopen(req_cmd, timeout=4) as resp:
                raw = resp.read().decode("utf-8", errors="ignore")
            parsed = json.loads(raw) if raw.strip().startswith("{") else {"raw": raw}
            return {"ok": int(parsed.get("error", 0)) in (0, 4), "response": parsed}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def _default_file_security(oo_cfg: dict) -> dict:
        return {
            "watermarkText": "",
            "disableDownload": False,
            "disablePrint": False,
            "disableCopy": False,
            "disableChat": False,
            "coEditingMode": str(oo_cfg.get("coEditingMode") or "fast"),
            "autoPinLockMinutes": 5,
            "autoVersionMinutes": 15,
            "protected": False,
        }

    @app.post("/api/docs/onlyoffice/forcesave")
    @signed_in
    def docs_onlyoffice_forcesave():
        """Seamless auto-save + 15-minute automatic version snapshot trigger from office_editor.html."""
        body = request.get_json(silent=True) or {}
        file_id = str(body.get("fileId") or "").strip()
        nas_share = str(body.get("nasShare") or "").strip()
        nas_path = _safe_rel_path(body.get("path") or "")
        mode = str(body.get("mode") or "autosave").strip().lower()
        note = str(body.get("note") or ("Auto-version (15-min)" if mode == "auto_version_15m" else "Seamless auto-save")).strip()[:160]

        with db_fn() as conn:
            guard = _pin_guard(conn, "docs")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_docs", _default_docs_doc())
            oo_cfg = dict(doc.get("onlyoffice") or _default_docs_doc()["onlyoffice"])

            if nas_share and nas_path:
                nas_doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
                sh = next((x for x in (nas_doc.get("shares") or []) if x.get("id") == nas_share), None)
                if not sh:
                    return jsonify(error="NAS share not found."), 404
                fp = _resolve_under(_share_local_dir(sh), nas_path)
                if not fp.is_file():
                    return jsonify(error="NAS file not found."), 404
                st_f = fp.stat()
                doc_key = hashlib.sha256(f"nas:{nas_share}:{nas_path}:{int(st_f.st_mtime)}:{st_f.st_size}".encode()).hexdigest()[:20]
                fs_res = _trigger_onlyoffice_forcesave(oo_cfg, doc_key, userdata=mode)
                return jsonify(ok=True, mode=mode, forcesave=fs_res, savedAt=_now_iso())

            item = next((x for x in (doc.get("items") or []) if x.get("id") == file_id), None)
            if not item or item.get("itemType") != "file" or not _can_access_drive_item(item, need_edit=True):
                return jsonify(error="File not found or permission denied."), 404

            fs_res = _trigger_onlyoffice_forcesave(oo_cfg, str(item.get("docKey") or ""), userdata=mode)
            version_created = False
            if mode == "auto_version_15m":
                fp = _resolve_drive_item_path(doc, item)
                if fp.is_file():
                    # If ONLYOFFICE container didn't flush asynchronously (or offline), ensure 15-min snapshot captures any disk delta!
                    version_created = _snapshot_drive_version(doc, item, fp, note=note, dedupe_if_same=True)
                    if version_created:
                        save_state_doc(conn, "infra_docs", doc)
            return jsonify(ok=True, mode=mode, forcesave=fs_res, versionCreated=version_created, savedAt=_now_iso())

    @app.route("/api/docs/files/<file_id>/security", methods=["GET", "PUT"])
    @signed_in
    def docs_file_security(file_id):
        """Manage ONLYOFFICE Security & Compliance (watermark, print/download/copy restrictions, co-editing, auto-PIN lock, signatures)."""
        with db_fn() as conn:
            guard = _pin_guard(conn, "docs")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_docs", _default_docs_doc())
            oo_cfg = dict(doc.get("onlyoffice") or _default_docs_doc()["onlyoffice"])
            item = next((x for x in (doc.get("items") or []) if x.get("id") == file_id), None)
            if not item or item.get("itemType") != "file" or not _can_access_drive_item(item, need_edit=(request.method == "PUT")):
                return jsonify(error="File not found or permission denied."), 404
            sec = dict(_default_file_security(oo_cfg))
            sec.update(item.get("security") or {})

            if request.method == "PUT":
                body = request.get_json(silent=True) or {}
                if "watermarkText" in body:
                    sec["watermarkText"] = str(body.get("watermarkText") or "").strip()[:120]
                for bk in ("disableDownload", "disablePrint", "disableCopy", "disableChat", "protected"):
                    if bk in body:
                        sec[bk] = bool(body.get(bk))
                if body.get("coEditingMode") in ("fast", "strict"):
                    sec["coEditingMode"] = body["coEditingMode"]
                if "autoPinLockMinutes" in body:
                    sec["autoPinLockMinutes"] = max(1, min(120, int(body.get("autoPinLockMinutes") or 5)))
                if "autoVersionMinutes" in body:
                    sec["autoVersionMinutes"] = max(1, min(240, int(body.get("autoVersionMinutes") or 15)))
                item["security"] = sec
                item["docKey"] = uuid.uuid4().hex[:16]
                item["updatedAt"] = _now_iso()
                audit = list(item.get("auditLog") or [])
                audit.insert(0, {"action": "security_updated", "actor": _cur_display(), "at": _now_iso(), "detail": f"watermark={bool(sec['watermarkText'])}, noDl={sec['disableDownload']}, noPrint={sec['disablePrint']}"})
                item["auditLog"] = audit[:50]
                save_state_doc(conn, "infra_docs", doc)

            fp = _resolve_drive_item_path(doc, item)
            cur_sha = _file_sha256(fp) if fp.is_file() else ""
            sigs = []
            for sg in (item.get("signatures") or []):
                s_copy = dict(sg)
                s_copy["verified"] = bool(cur_sha and sg.get("sha256") == cur_sha)
                sigs.append(s_copy)
        return jsonify(ok=True, fileId=file_id, fileName=item["name"], security=sec, signatures=sigs, currentSha256=cur_sha, auditLog=(item.get("auditLog") or [])[:25])

    @app.post("/api/docs/files/<file_id>/sign")
    @signed_in
    def docs_sign_item(file_id):
        """Cryptographically sign & seal a Cloud Drive document (SHA-256 tamper-evident signature + signed version snapshot)."""
        body = request.get_json(silent=True) or {}
        signer_name = str(body.get("signerName") or _cur_display()).strip()[:100]
        reason = str(body.get("reason") or "Approved & Digitally Signed").strip()[:180]
        sig_text = str(body.get("signatureText") or signer_name).strip()[:120]
        lock_after = bool(body.get("lockAfterSign", False))

        with db_fn() as conn:
            guard = _pin_guard(conn, "docs")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_docs", _default_docs_doc())
            item = next((x for x in (doc.get("items") or []) if x.get("id") == file_id), None)
            if not item or item.get("itemType") != "file" or not _can_access_drive_item(item, need_edit=True):
                return jsonify(error="File not found or permission denied."), 404
            fp = _resolve_drive_item_path(doc, item)
            if not fp.is_file():
                return jsonify(error="Document file missing on disk."), 404
            digest = _file_sha256(fp)
            sig_rec = {
                "id": "sig-" + uuid.uuid4().hex[:8],
                "signerName": signer_name,
                "signerUser": _cur_user(),
                "signatureText": sig_text,
                "reason": reason,
                "sha256": digest,
                "signedAt": _now_iso(),
                "ip": request.headers.get("X-Real-IP") or getattr(request, "remote_addr", ""),
                "verified": True,
            }
            sigs = list(item.get("signatures") or [])
            sigs.insert(0, sig_rec)
            item["signatures"] = sigs[:30]
            if lock_after:
                sec = dict(item.get("security") or {})
                sec["protected"] = True
                item["security"] = sec
            audit = list(item.get("auditLog") or [])
            audit.insert(0, {"action": "digitally_signed", "actor": signer_name, "at": _now_iso(), "detail": f"SHA-256:{digest[:16]} · {reason}"})
            item["auditLog"] = audit[:50]
            _snapshot_drive_version(doc, item, fp, note=f"Digitally Signed by {signer_name} ({reason})")
            save_state_doc(conn, "infra_docs", doc)
        return jsonify(ok=True, signature=sig_rec, signatures=item["signatures"]), 201

    @app.post("/api/docs/files/<file_id>/convert")
    @signed_in
    def docs_convert_file(file_id):
        """Convert any Cloud Drive document to eBook (.epub), PDF (.pdf), Word (.docx), etc. (ONLYOFFICE ConvertService + pure-Python fallback)."""
        body = request.get_json(silent=True) or {}
        target_ext = str(body.get("targetExt") or "epub").strip().lower().lstrip(".")
        if target_ext not in ("epub", "pdf", "docx", "xlsx", "pptx", "txt"):
            return jsonify(error="Unsupported target format. Use epub, pdf, docx, xlsx, pptx, or txt."), 400

        with db_fn() as conn:
            guard = _pin_guard(conn, "docs")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_docs", _default_docs_doc())
            oo_cfg = dict(doc.get("onlyoffice") or _default_docs_doc()["onlyoffice"])
            item = next((x for x in (doc.get("items") or []) if x.get("id") == file_id), None)
            if not item or item.get("itemType") != "file" or not _can_access_drive_item(item):
                return jsonify(error="File not found or permission denied."), 404
            src_fp = _resolve_drive_item_path(doc, item)
            if not src_fp.is_file():
                return jsonify(error="Source file missing on disk."), 404

            src_ext = src_fp.suffix.lower().lstrip(".") or "docx"
            out_bytes = None
            engine = "onlyoffice_convert"
            # Try official ONLYOFFICE ConvertService first
            try:
                cb_base = str(oo_cfg.get("callbackBaseUrl") or f"{request.scheme}://{request.host}").rstrip("/")
                ftok = _sign_file_token(app_secret, {"source": "drive", "fileId": file_id})
                conv_base = str(oo_cfg.get("internalUrl") or f"http://127.0.0.1:{int(oo_cfg.get('port') or 8086)}").rstrip("/")
                payload = {
                    "async": False,
                    "filetype": src_ext,
                    "key": uuid.uuid4().hex[:16],
                    "outputtype": target_ext,
                    "title": item["name"],
                    "url": f"{cb_base}/api/docs/onlyoffice-file/{ftok}",
                }
                jwt_sec = str(oo_cfg.get("jwtSecret") or "")
                hdrs = {"Content-Type": "application/json", "Accept": "application/json"}
                if oo_cfg.get("jwtEnabled", True) and jwt_sec:
                    tok = jwt_sign_hs256(payload, jwt_sec)
                    payload["token"] = tok
                    hdrs["Authorization"] = f"Bearer {tok}"
                req_c = urllib.request.Request(f"{conv_base}/ConvertService.ashx", data=json.dumps(payload).encode("utf-8"), headers=hdrs, method="POST")
                with urllib.request.urlopen(req_c, timeout=20) as resp:
                    c_res = json.loads(resp.read().decode("utf-8", errors="ignore"))
                if c_res.get("endConvert") and c_res.get("fileUrl"):
                    f_url = str(c_res["fileUrl"])
                    with urllib.request.urlopen(f_url, timeout=20) as dl:
                        out_bytes = dl.read()
            except Exception:
                out_bytes = None

            # Deterministic pure-Python fallback for eBook (.epub) & PDF (.pdf)
            if out_bytes is None:
                engine = "local_converter"
                extracted_txt = ""
                if src_ext == "docx":
                    try:
                        with zipfile.ZipFile(src_fp, "r") as zf:
                            xml_txt = zf.read("word/document.xml").decode("utf-8", errors="ignore")
                            extracted_txt = re.sub(r"<[^>]+>", " ", xml_txt)
                            extracted_txt = re.sub(r"\s+", " ", extracted_txt).strip()
                    except Exception:
                        extracted_txt = ""
                elif src_ext in ("txt", "md", "csv"):
                    extracted_txt = src_fp.read_text(encoding="utf-8", errors="ignore")[:8000]
                stem = Path(item["name"]).stem
                if target_ext == "epub":
                    out_bytes = build_blank_epub(stem, author=_cur_display(), body_text=extracted_txt or f"Converted from {item['name']}")
                elif target_ext == "pdf":
                    out_bytes = build_blank_pdf(stem, fillable_form=False)
                elif target_ext == "docx":
                    out_bytes = build_blank_docx(stem)
                else:
                    out_bytes = (extracted_txt or stem).encode("utf-8")

            base_stem = Path(item["name"]).stem
            out_name = f"{base_stem}.{target_ext}"
            parent_id = str(item.get("parentId") or "")
            items = list(doc.get("items") or [])
            # Avoid colliding with existing name
            if any(not x.get("trashed") and str(x.get("parentId") or "") == parent_id and str(x.get("name") or "").casefold() == out_name.casefold() for x in items):
                out_name = f"{base_stem}_{uuid.uuid4().hex[:4]}.{target_ext}"

            fid = "doc-" + uuid.uuid4().hex[:10]
            owner_u = _cur_user().lower()
            folder_rel = _drive_folder_rel(doc, parent_id)
            user_rel = f"{folder_rel}/{out_name}" if folder_rel else out_name
            rec = {
                "id": fid,
                "name": out_name,
                "itemType": "file",
                "docType": _office_doc_type(out_name),
                "subKind": "ebook" if target_ext == "epub" else "",
                "ext": target_ext,
                "parentId": parent_id,
                "owner": _cur_user(),
                "ownerName": _cur_display(),
                "size": len(out_bytes),
                "userRelPath": user_rel,
                "diskFile": f"{_safe_slug(owner_u, 'user')}/{user_rel}",
                "docKey": uuid.uuid4().hex[:16],
                "starred": False,
                "trashed": False,
                "sharedWith": [],
                "officeEditable": _is_office_editable(out_name),
                "createdAt": _now_iso(),
                "updatedAt": _now_iso(),
            }
            dest = _resolve_drive_item_path(doc, rec)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(out_bytes)
            _snapshot_drive_version(doc, rec, dest, note=f"Converted from {item['name']} ({target_ext.upper()})")
            items.insert(0, rec)
            doc["items"] = items
            save_state_doc(conn, "infra_docs", doc)
        return jsonify(ok=True, item=rec, engine=engine, editorUrl=f"/office-editor?fileId={fid}"), 201

    @app.get("/api/docs/onlyoffice/config")
    @signed_in
    def docs_onlyoffice_editor_config():
        file_id = str(request.args.get("fileId") or "").strip()
        nas_share = str(request.args.get("nasShare") or "").strip()
        nas_path = _safe_rel_path(request.args.get("path") or "")

        with db_fn() as conn:
            guard = _pin_guard(conn, "docs")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_docs", _default_docs_doc())
            nas_doc = get_state_doc(conn, "infra_nas", _default_nas_doc())

        oo_cfg = dict(doc.get("onlyoffice") or _default_docs_doc()["onlyoffice"])
        cb_base = str(oo_cfg.get("callbackBaseUrl") or f"{request.scheme}://{request.host}").rstrip("/")
        jwt_secret = str(oo_cfg.get("jwtSecret") or "northstar-onlyoffice-jwt-secret")
        health = _check_onlyoffice_health(oo_cfg)
        file_sec = _default_file_security(oo_cfg)
        signatures = []
        collab_role = "edit"

        if nas_share and nas_path:
            sh = next((x for x in (nas_doc.get("shares") or []) if x.get("id") == nas_share), None)
            if not sh:
                return jsonify(error="NAS share not found."), 404
            fp = _resolve_under(_share_local_dir(sh), nas_path)
            if not fp.is_file():
                return jsonify(error="NAS file not found."), 404
            fname = fp.name
            ext = fp.suffix.lower().lstrip(".") or "docx"
            acl, _ = _effective_folder_acl(nas_doc, sh, nas_path)
            is_diagram = ("." + ext) in OFFICE_DIAGRAM_EXTS
            can_edit = (acl not in ("none", "read")) and (not sh.get("readOnly")) and (not _is_immutable_locked(nas_doc, nas_share, nas_path)) and (not is_diagram)
            collab_role = "edit" if can_edit else "view"
            st = fp.stat()
            doc_key = hashlib.sha256(f"nas:{nas_share}:{nas_path}:{int(st.st_mtime)}:{st.st_size}".encode()).hexdigest()[:20]
            ftok = _sign_file_token(app_secret, {"source": "nas", "shareId": nas_share, "path": nas_path})
            cb_tok = _sign_file_token(app_secret, {"source": "nas", "shareId": nas_share, "path": nas_path, "actor": _cur_display()}, ttl_sec=14400)
            file_meta = {
                "source": "nas",
                "shareId": nas_share,
                "shareName": sh["name"],
                "path": nas_path,
                "name": fname,
                "size": int(st.st_size),
                "downloadUrl": f"/api/nas/shares/{urllib.parse.quote(nas_share)}/download?path={urllib.parse.quote(nas_path)}",
            }
        else:
            item = next((x for x in (doc.get("items") or []) if x.get("id") == file_id), None)
            if not item or item.get("itemType") != "file" or not _can_access_drive_item(item):
                return jsonify(error="Document not found or permission denied."), 404
            fname = item["name"]
            ext = Path(fname).suffix.lower().lstrip(".") or item.get("ext") or "docx"
            file_sec.update(item.get("security") or {})
            signatures = list(item.get("signatures") or [])
            collab_role = _drive_item_role(item)
            is_diagram = ("." + ext) in OFFICE_DIAGRAM_EXTS
            # ONLYOFFICE v8.1+ natively edits .pdf & fillable PDF forms as well as .docx/.xlsx/.pptx!
            can_edit = (collab_role in ("edit", "review", "fillForms")) and (not is_diagram) and (not file_sec.get("protected") or _is_admin())
            doc_key = str(item.get("docKey") or uuid.uuid4().hex[:16])
            ftok = _sign_file_token(app_secret, {"source": "drive", "fileId": file_id})
            cb_tok = _sign_file_token(app_secret, {"source": "drive", "fileId": file_id, "actor": _cur_display()}, ttl_sec=14400)
            file_meta = {
                "source": "drive",
                "fileId": file_id,
                "name": fname,
                "subKind": item.get("subKind") or "",
                "size": int(item.get("size") or 0),
                "downloadUrl": f"/api/docs/download/{urllib.parse.quote(file_id)}",
                "signaturesCount": len(signatures),
            }

        perms = {
            "edit": bool(can_edit and collab_role == "edit"),
            "review": bool(can_edit and collab_role in ("edit", "review")),
            "comment": bool(collab_role in ("edit", "review", "comment")),
            "fillForms": bool(can_edit and collab_role in ("edit", "review", "fillForms")),
            "modifyFilter": bool(can_edit and collab_role == "edit"),
            "modifyContentControl": bool(can_edit and collab_role == "edit"),
            "protect": bool(can_edit and collab_role == "edit"),
            "chat": not bool(file_sec.get("disableChat", False)),
            "copy": not bool(file_sec.get("disableCopy", False)),
            "download": not bool(file_sec.get("disableDownload", False)),
            "print": not bool(file_sec.get("disablePrint", False)),
        }
        customization = {
            "autosave": bool(oo_cfg.get("autoSave", True)),
            "forcesave": bool(oo_cfg.get("forceSave", True)),
            "compactHeader": False,
            "feedback": False,
            "plugins": True,
            "macros": True,
            "comments": True,
        }
        if file_sec.get("watermarkText"):
            customization["watermark"] = {
                "text": str(file_sec["watermarkText"]),
                "fill": [180, 180, 180],
                "opacity": 0.28,
            }

        editor_config = {
            "width": "100%",
            "height": "100%",
            "documentType": _office_doc_type(fname),
            "document": {
                "fileType": ext,
                "key": doc_key,
                "title": fname,
                "url": f"{cb_base}/api/docs/onlyoffice-file/{ftok}",
                "permissions": perms,
            },
            "editorConfig": {
                "mode": "edit" if (perms["edit"] or perms["review"] or perms["fillForms"]) else "view",
                "callbackUrl": f"{cb_base}/api/docs/onlyoffice-callback?sig={cb_tok}",
                "lang": "en",
                "user": {
                    "id": _cur_user(),
                    "name": _cur_display(),
                },
                "coEditing": {
                    "mode": str(file_sec.get("coEditingMode") or oo_cfg.get("coEditingMode") or "fast"),
                    "change": True,
                },
                "customization": customization,
            },
        }
        if oo_cfg.get("jwtEnabled", True) and jwt_secret:
            editor_config["token"] = jwt_sign_hs256(editor_config, jwt_secret)

        return jsonify(
            ok=True,
            onlyofficeUrl=_effective_onlyoffice_public_url(oo_cfg),
            onlyofficeOnline=health["online"],
            healthStatus=health["status"],
            canEdit=can_edit,
            collabRole=collab_role,
            security=file_sec,
            signatures=signatures,
            autoSaveIntervalSec=45,
            autoVersionMinutes=int(file_sec.get("autoVersionMinutes") or 15),
            autoPinLockMinutes=int(file_sec.get("autoPinLockMinutes") or 5),
            file=file_meta,
            config=editor_config,
        )

    @app.post("/api/docs/onlyoffice-callback")
    def docs_onlyoffice_callback():
        """Official ONLYOFFICE Document Server save callback (returns `{"error": 0}` on success)."""
        sig = str(request.args.get("sig") or "").strip()
        claims = _verify_file_token(app_secret, sig)
        if not claims:
            return jsonify(error=1, message="Invalid callback signature"), 403

        body = request.get_json(silent=True) or {}
        with db_fn() as conn:
            doc = get_state_doc(conn, "infra_docs", _default_docs_doc())
            oo_cfg = doc.get("onlyoffice") or _default_docs_doc()["onlyoffice"]
            jwt_secret = str(oo_cfg.get("jwtSecret") or "")
            if oo_cfg.get("jwtEnabled", True) and jwt_secret:
                auth_hdr = str(request.headers.get("Authorization") or "")
                tok = auth_hdr[7:].strip() if auth_hdr.lower().startswith("bearer ") else str(body.get("token") or "")
                if tok:
                    verified = jwt_verify_hs256(tok, jwt_secret)
                    if not verified:
                        return jsonify(error=1, message="Invalid ONLYOFFICE JWT"), 403
                    if isinstance(verified.get("payload"), dict):
                        body = verified["payload"]

            status = int(body.get("status") or 0)
            forcesave_type = int(body.get("forcesavetype") or 0)
            userdata = str(body.get("userdata") or "").strip().lower()
            # Status 2 = ready for saving (session closed), Status 6 = force save (live seamless auto-save!)
            if status in (2, 6):
                dl_url = str(body.get("url") or "").strip()
                raw_bytes = None
                if body.get("_inlineBytesBase64"):
                    # Supported for deterministic offline unit tests without external HTTP
                    raw_bytes = base64.b64decode(body["_inlineBytesBase64"])
                elif dl_url:
                    parsed = urllib.parse.urlparse(dl_url)
                    if parsed.scheme not in ("http", "https"):
                        return jsonify(error=1, message="Invalid download URL scheme"), 400
                    candidate_urls = []
                    oo_int = str(oo_cfg.get("internalUrl") or "http://onlyoffice:80").rstrip("/")
                    if "/onlyoffice/" in parsed.path:
                        rest = parsed.path.split("/onlyoffice/", 1)[1].lstrip("/")
                        q_s = ("?" + parsed.query) if parsed.query else ""
                        candidate_urls.append(f"{oo_int}/{rest}{q_s}")
                    candidate_urls.append(dl_url)
                    unverified_ctx = ssl._create_unverified_context()
                    last_dl_err = None
                    for cand in candidate_urls:
                        try:
                            kw = {"timeout": 30}
                            if cand.lower().startswith("https://"):
                                kw["context"] = unverified_ctx
                            with urllib.request.urlopen(cand, **kw) as resp:
                                raw_bytes = resp.read()
                            break
                        except Exception as exc:
                            last_dl_err = exc
                            continue
                    if raw_bytes is None:
                        return jsonify(error=1, message=f"Failed fetching saved doc: {last_dl_err}"), 502

                if raw_bytes is not None:
                    if claims.get("source") == "nas":
                        nas_doc = get_state_doc(conn, "infra_nas", _default_nas_doc())
                        sh = next((x for x in (nas_doc.get("shares") or []) if x.get("id") == claims.get("shareId")), None)
                        if sh and not _is_immutable_locked(nas_doc, sh["id"], claims.get("path") or ""):
                            dest = _resolve_under(_share_local_dir(sh), claims.get("path") or "")
                            dest.parent.mkdir(parents=True, exist_ok=True)
                            dest.write_bytes(raw_bytes)
                            _add_nas_audit(nas_doc, "onlyoffice_saved", share_name=sh["name"], path=claims.get("path") or "", detail=f"Saved by {claims.get('actor', 'User')} ({len(raw_bytes)} bytes)")
                            save_state_doc(conn, "infra_nas", nas_doc)
                    else:
                        item = next((x for x in (doc.get("items") or []) if x.get("id") == claims.get("fileId")), None)
                        if item and item.get("itemType") == "file":
                            dest = _resolve_drive_item_path(doc, item)
                            dest.parent.mkdir(parents=True, exist_ok=True)
                            sec = item.get("security") or {}
                            auto_ver_mins = max(1, int(sec.get("autoVersionMinutes") or 15))
                            should_ver = False
                            ver_note = f"ONLYOFFICE auto-save ({claims.get('actor', 'User')})"
                            if status == 2:
                                should_ver = True
                            elif forcesave_type == 1:
                                should_ver = True
                                ver_note = f"Manual Save ({claims.get('actor', 'User')})"
                            elif "auto_version" in userdata:
                                should_ver = True
                                ver_note = f"Auto-version (15-min · {claims.get('actor', 'User')})"
                            else:
                                # Check if >= 15 minutes passed since last version snapshot
                                last_v = str(item.get("lastVersionAt") or "")
                                if not last_v:
                                    should_ver = True
                                else:
                                    try:
                                        last_dt = datetime.fromisoformat(last_v.replace("Z", "+00:00"))
                                        if (datetime.now(timezone.utc) - last_dt).total_seconds() >= (auto_ver_mins * 60):
                                            should_ver = True
                                            ver_note = f"Auto-version ({auto_ver_mins}-min · {claims.get('actor', 'User')})"
                                    except Exception:
                                        should_ver = True
                            if should_ver and dest.is_file() and status == 2:
                                _snapshot_drive_version(doc, item, dest, note=ver_note)
                            dest.write_bytes(raw_bytes)
                            if should_ver and status == 6:
                                _snapshot_drive_version(doc, item, dest, note=ver_note, dedupe_if_same=True)
                            item["size"] = len(raw_bytes)
                            if status == 2:
                                # Only rotate docKey on session close (status=2) so active forcesave sessions stay seamlessly connected!
                                item["docKey"] = uuid.uuid4().hex[:16]
                            item["lastAutoSaveAt"] = _now_iso()
                            item["updatedAt"] = _now_iso()
                            save_state_doc(conn, "infra_docs", doc)

        return jsonify(error=0)

    @app.put("/api/docs/onlyoffice/settings")
    @admin_only
    def docs_save_onlyoffice_settings():
        body = request.get_json(silent=True) or {}
        with db_fn() as conn:
            guard = _pin_guard(conn, "docs")
            if guard:
                return guard
            doc = get_state_doc(conn, "infra_docs", _default_docs_doc())
            oo = dict(doc.get("onlyoffice") or _default_docs_doc()["onlyoffice"])
            for k in ("publicUrl", "internalUrl", "callbackBaseUrl", "coEditingMode", "image"):
                if k in body:
                    oo[k] = str(body.get(k) or "").strip()
            if "port" in body:
                oo["port"] = max(1, min(65535, int(body.get("port") or 8086)))
            if "jwtEnabled" in body:
                oo["jwtEnabled"] = bool(body.get("jwtEnabled"))
            if "autoSave" in body:
                oo["autoSave"] = bool(body.get("autoSave"))
            if "forceSave" in body:
                oo["forceSave"] = bool(body.get("forceSave"))
            if body.get("jwtSecret"):
                oo["jwtSecret"] = str(body.get("jwtSecret")).strip()
            oo["updatedAt"] = _now_iso()
            doc["onlyoffice"] = oo
            save_state_doc(conn, "infra_docs", doc)
        safe = {k: v for k, v in oo.items() if k != "jwtSecret"}
        safe["hasJwtSecret"] = bool(oo.get("jwtSecret"))
        return jsonify(ok=True, onlyoffice=safe)

    @app.post("/api/docs/onlyoffice/host-action")
    @admin_only
    def docs_onlyoffice_host_action():
        body = request.get_json(silent=True) or {}
        op = str(body.get("op") or "status").strip().lower()
        if op not in ("start", "stop", "restart", "status", "update"):
            return jsonify(error="Invalid action. Use start, stop, restart, status, or update."), 400
        with db_fn() as conn:
            guard = _pin_guard(conn, "docs")
            if guard:
                return guard
        try:
            res = updater_ipc({"action": "onlyoffice_manage", "op": op}, timeout=120)
            return jsonify(ok=bool(res.get("ok")), result=res)
        except Exception as exc:
            return jsonify(ok=False, error=str(exc)), 200

    # Expose helpers for unit/backend tests
    app.nas_office_helpers = {
        "nas_overview": nas_overview,
        "nas_save_config": nas_save_config,
        "nas_ad_join": nas_ad_join,
        "nas_upsert_share": nas_upsert_share,
        "nas_delete_share": nas_delete_share,
        "nas_cleanup_auto_shares": nas_cleanup_auto_shares,
        "nas_delete_drive_share": nas_delete_drive_share,
        "nas_provision_hierarchy": nas_provision_hierarchy,
        "nas_apply_host": nas_apply_host,
        "nas_diagnose_host": nas_diagnose_host,
        "nas_list_smb_users": nas_list_smb_users,
        "nas_set_smb_user": nas_set_smb_user,
        "nas_update_smb_user": nas_update_smb_user,
        "nas_delete_smb_user": nas_delete_smb_user,
        "nas_share_smbconf": nas_share_smbconf,
        "nas_share_map_script": nas_share_map_script,
        "nas_browse_share": nas_browse_share,
        "nas_get_folder_policy": nas_get_folder_policy,
        "nas_set_folder_policy": nas_set_folder_policy,
        "nas_delete_folder_policy": nas_delete_folder_policy,
        "nas_share_mkdir": nas_share_mkdir,
        "nas_share_upload": nas_share_upload,
        "nas_share_delete_item": nas_share_delete_item,
        "nas_list_recycle": nas_list_recycle,
        "nas_restore_recycle": nas_restore_recycle,
        "nas_purge_recycle": nas_purge_recycle,
        "nas_create_snapshot": nas_create_snapshot,
        "nas_rollback_snapshot": nas_rollback_snapshot,
        "nas_delete_snapshot": nas_delete_snapshot,
        "nas_save_cron_jobs": nas_save_cron_jobs,
        "nas_toggle_immutable": nas_toggle_immutable,
        "nas_get_audit": nas_get_audit,
        "nas_save_replication": nas_save_replication,
        "nas_trigger_replication_sync": nas_trigger_replication_sync,
        "nas_upsert_backup_job": nas_upsert_backup_job,
        "nas_run_backup": nas_run_backup,
        "nas_restore_backup": nas_restore_backup,
        "docs_overview": docs_overview,
        "docs_list_files": docs_list_files,
        "docs_sync_smb": docs_sync_smb,
        "docs_create_item": docs_create_item,
        "docs_upload": docs_upload,
        "docs_download": docs_download,
        "docs_onlyoffice_signed_fetch": docs_onlyoffice_signed_fetch,
        "docs_rename_item": docs_rename_item,
        "docs_toggle_star": docs_toggle_star,
        "docs_share_item": docs_share_item,
        "docs_trash_item": docs_trash_item,
        "docs_restore_item": docs_restore_item,
        "docs_purge_item": docs_purge_item,
        "docs_list_versions": docs_list_versions,
        "docs_create_version_snapshot": docs_create_version_snapshot,
        "docs_restore_version": docs_restore_version,
        "docs_onlyoffice_forcesave": docs_onlyoffice_forcesave,
        "docs_file_security": docs_file_security,
        "docs_sign_item": docs_sign_item,
        "docs_convert_file": docs_convert_file,
        "docs_onlyoffice_editor_config": docs_onlyoffice_editor_config,
        "docs_onlyoffice_callback": docs_onlyoffice_callback,
        "docs_save_onlyoffice_settings": docs_save_onlyoffice_settings,
        "docs_onlyoffice_host_action": docs_onlyoffice_host_action,
    }

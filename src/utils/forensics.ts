import { bytesToHex } from './cryptoTools.ts';

export interface ExifMetadataReport {
  fileName: string;
  fileSizeBytes: number;
  mimeType: string;
  lastModified: string;
  magicSignature: string;
  sha256: string;
  dimensions?: string;
  exifTags: Array<{ tag: string; value: string }>;
  gps?: {
    latitude: number;
    longitude: number;
    altitudeMeters?: number;
    timestamp?: string;
  };
  notes: string[];
}

export interface StringsExtractionReport {
  fileName: string;
  fileSizeBytes: number;
  sha256: string;
  asciiCount: number;
  utf16Count: number;
  interestingIocs: Array<{ kind: string; value: string }>;
  stringsPreview: string[];
  truncated: boolean;
}

function detectMagicSignature(bytes: Uint8Array): string {
  if (bytes.length < 4) return 'Too small (<4 bytes)';
  const hex4 = bytesToHex(bytes.slice(0, 4)).toUpperCase();
  if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return 'JPEG / JFIF / EXIF (FF D8 FF)';
  if (hex4 === '89504E47') return 'PNG Image (89 50 4E 47)';
  if (hex4 === '47494638') return 'GIF Image (GIF8)';
  if (hex4 === '52494646' && bytes.length >= 12) {
    const fourcc = String.fromCharCode(bytes[8], bytes[9], bytes[10], bytes[11]);
    return `RIFF Container (${fourcc})`;
  }
  if (hex4 === '25504446') return 'PDF Document (%PDF)';
  if (hex4 === '504B0304') return 'ZIP / DOCX / APK / JAR Archive (PK 03 04)';
  if (hex4 === '7F454C46') return 'ELF Executable / Shared Object (7F ELF)';
  if (bytes[0] === 0x4d && bytes[1] === 0x5a) return 'Windows PE / DOS MZ Executable (MZ)';
  if (hex4 === '53514C69') return 'SQLite 3 Database';
  if (bytes[0] === 0x1f && bytes[1] === 0x8b) return 'GZIP Compressed Stream (1F 8B)';
  if (bytes.length >= 8 && String.fromCharCode(bytes[4], bytes[5], bytes[6], bytes[7]) === 'ftyp') {
    return 'ISO Base Media / MP4 / HEIC (ftyp)';
  }
  return `Binary / Text (Magic: ${hex4})`;
}

const IFD0_TAGS: Record<number, string> = {
  0x010e: 'ImageDescription',
  0x010f: 'Make',
  0x0110: 'Model',
  0x0112: 'Orientation',
  0x011a: 'XResolution',
  0x011b: 'YResolution',
  0x0128: 'ResolutionUnit',
  0x0131: 'Software',
  0x0132: 'DateTime',
  0x013b: 'Artist',
  0x013e: 'WhitePoint',
  0x8298: 'Copyright',
  0x8769: 'ExifIFDPointer',
  0x8825: 'GPSInfoIFDPointer',
};

const EXIF_TAGS: Record<number, string> = {
  0x829a: 'ExposureTime',
  0x829d: 'FNumber',
  0x8822: 'ExposureProgram',
  0x8827: 'ISOSpeedRatings',
  0x9000: 'ExifVersion',
  0x9003: 'DateTimeOriginal',
  0x9004: 'DateTimeDigitized',
  0x9010: 'OffsetTime',
  0x9011: 'OffsetTimeOriginal',
  0x9201: 'ShutterSpeedValue',
  0x9202: 'ApertureValue',
  0x9204: 'ExposureBiasValue',
  0x9209: 'Flash',
  0x920a: 'FocalLength',
  0x9291: 'SubSecTimeOriginal',
  0xa001: 'ColorSpace',
  0xa002: 'PixelXDimension',
  0xa003: 'PixelYDimension',
  0xa405: 'FocalLengthIn35mmFilm',
  0xa430: 'CameraOwnerName',
  0xa431: 'BodySerialNumber',
  0xa432: 'LensSpecification',
  0xa433: 'LensMake',
  0xa434: 'LensModel',
};

const ORIENTATION_LABELS: Record<number, string> = {
  1: 'Horizontal (normal)',
  2: 'Mirror horizontal',
  3: 'Rotate 180',
  4: 'Mirror vertical',
  5: 'Mirror horizontal + rotate 270 CW',
  6: 'Rotate 90 CW',
  7: 'Mirror horizontal + rotate 90 CW',
  8: 'Rotate 270 CW',
};

function readAscii(view: DataView, start: number, maxLen: number): string {
  const chars: number[] = [];
  const end = Math.min(view.byteLength, start + maxLen);
  for (let i = start; i < end; i++) {
    const b = view.getUint8(i);
    if (b === 0) break;
    if (b >= 0x20 && b <= 0x7e) chars.push(b);
  }
  return String.fromCharCode(...chars).trim();
}

function readTiffValue(
  view: DataView,
  tiffStart: number,
  entryOffset: number,
  littleEndian: boolean,
): { type: number; count: number; rawValue: number | string | number[] | null } {
  const type = view.getUint16(entryOffset + 2, littleEndian);
  const count = view.getUint32(entryOffset + 4, littleEndian);
  const valueOrOffset = entryOffset + 8;

  const typeSizes: Record<number, number> = {
    1: 1, // BYTE
    2: 1, // ASCII
    3: 2, // SHORT
    4: 4, // LONG
    5: 8, // RATIONAL
    7: 1, // UNDEFINED
    9: 4, // SLONG
    10: 8, // SRATIONAL
  };

  const unitSize = typeSizes[type] || 1;
  const totalBytes = count * unitSize;
  const dataOffset =
    totalBytes <= 4 ? valueOrOffset : tiffStart + view.getUint32(valueOrOffset, littleEndian);

  if (dataOffset < tiffStart || dataOffset + totalBytes > view.byteLength) {
    return { type, count, rawValue: null };
  }

  if (type === 2) {
    return { type, count, rawValue: readAscii(view, dataOffset, count) };
  }
  if (type === 3) {
    if (count === 1) return { type, count, rawValue: view.getUint16(dataOffset, littleEndian) };
    const arr: number[] = [];
    for (let i = 0; i < Math.min(count, 8); i++) {
      arr.push(view.getUint16(dataOffset + i * 2, littleEndian));
    }
    return { type, count, rawValue: arr };
  }
  if (type === 4) {
    if (count === 1) return { type, count, rawValue: view.getUint32(dataOffset, littleEndian) };
    const arr: number[] = [];
    for (let i = 0; i < Math.min(count, 8); i++) {
      arr.push(view.getUint32(dataOffset + i * 4, littleEndian));
    }
    return { type, count, rawValue: arr };
  }
  if (type === 5 || type === 10) {
    const readRat = (off: number) => {
      const num =
        type === 10 ? view.getInt32(off, littleEndian) : view.getUint32(off, littleEndian);
      const den =
        type === 10 ? view.getInt32(off + 4, littleEndian) : view.getUint32(off + 4, littleEndian);
      return den === 0 ? 0 : num / den;
    };
    if (count === 1) return { type, count, rawValue: readRat(dataOffset) };
    const arr: number[] = [];
    for (let i = 0; i < Math.min(count, 6); i++) {
      arr.push(readRat(dataOffset + i * 8));
    }
    return { type, count, rawValue: arr };
  }
  if (type === 1) {
    if (count === 1) return { type, count, rawValue: view.getUint8(dataOffset) };
    const arr: number[] = [];
    for (let i = 0; i < Math.min(count, 8); i++) arr.push(view.getUint8(dataOffset + i));
    return { type, count, rawValue: arr };
  }
  return { type, count, rawValue: null };
}

function parseIfdEntries(
  view: DataView,
  tiffStart: number,
  ifdOffset: number,
  littleEndian: boolean,
): Array<{ tagId: number; rawValue: number | string | number[] | null }> {
  const absIfd = tiffStart + ifdOffset;
  if (absIfd + 2 > view.byteLength) return [];
  const numEntries = view.getUint16(absIfd, littleEndian);
  const out: Array<{ tagId: number; rawValue: number | string | number[] | null }> = [];
  for (let i = 0; i < Math.min(numEntries, 150); i++) {
    const entryOffset = absIfd + 2 + i * 12;
    if (entryOffset + 12 > view.byteLength) break;
    const tagId = view.getUint16(entryOffset, littleEndian);
    const { rawValue } = readTiffValue(view, tiffStart, entryOffset, littleEndian);
    out.push({ tagId, rawValue });
  }
  return out;
}

function dmsToDecimal(dms: number[], ref: string): number | null {
  if (!Array.isArray(dms) || dms.length < 3) return null;
  const deg = dms[0] + dms[1] / 60 + dms[2] / 3600;
  if (!Number.isFinite(deg)) return null;
  const sign = ref.toUpperCase() === 'S' || ref.toUpperCase() === 'W' ? -1 : 1;
  return Math.round(deg * sign * 1_000_000) / 1_000_000;
}

function parseTiffExifBlock(
  view: DataView,
  tiffStart: number,
): {
  tags: Array<{ tag: string; value: string }>;
  gps?: ExifMetadataReport['gps'];
} {
  if (tiffStart + 8 > view.byteLength) return { tags: [] };
  const byteOrder = view.getUint16(tiffStart, false);
  const littleEndian = byteOrder === 0x4949;
  if (!littleEndian && byteOrder !== 0x4d4d) return { tags: [] };

  const magic42 = view.getUint16(tiffStart + 2, littleEndian);
  if (magic42 !== 42) return { tags: [] };

  const firstIfdOffset = view.getUint32(tiffStart + 4, littleEndian);
  const ifd0 = parseIfdEntries(view, tiffStart, firstIfdOffset, littleEndian);

  const tags: Array<{ tag: string; value: string }> = [];
  let exifIfdOffset: number | null = null;
  let gpsIfdOffset: number | null = null;

  for (const entry of ifd0) {
    if (entry.tagId === 0x8769 && typeof entry.rawValue === 'number') {
      exifIfdOffset = entry.rawValue;
      continue;
    }
    if (entry.tagId === 0x8825 && typeof entry.rawValue === 'number') {
      gpsIfdOffset = entry.rawValue;
      continue;
    }
    const name = IFD0_TAGS[entry.tagId];
    if (name && entry.rawValue !== null && entry.rawValue !== '') {
      let val = Array.isArray(entry.rawValue)
        ? entry.rawValue.map((n) => Math.round(n * 1000) / 1000).join(', ')
        : String(entry.rawValue);
      if (entry.tagId === 0x0112 && typeof entry.rawValue === 'number') {
        val = ORIENTATION_LABELS[entry.rawValue] || val;
      }
      tags.push({ tag: name, value: val });
    }
  }

  if (exifIfdOffset !== null) {
    const exifEntries = parseIfdEntries(view, tiffStart, exifIfdOffset, littleEndian);
    for (const entry of exifEntries) {
      const name = EXIF_TAGS[entry.tagId];
      if (!name || entry.rawValue === null || entry.rawValue === '') continue;
      let val = '';
      if (entry.tagId === 0x829a && typeof entry.rawValue === 'number' && entry.rawValue > 0) {
        val = entry.rawValue < 1 ? `1/${Math.round(1 / entry.rawValue)}s` : `${entry.rawValue.toFixed(2)}s`;
      } else if (entry.tagId === 0x829d && typeof entry.rawValue === 'number') {
        val = `f/${Math.round(entry.rawValue * 10) / 10}`;
      } else if (entry.tagId === 0x920a && typeof entry.rawValue === 'number') {
        val = `${Math.round(entry.rawValue * 10) / 10} mm`;
      } else if (Array.isArray(entry.rawValue)) {
        val = entry.rawValue.map((n) => Math.round(n * 100) / 100).join(', ');
      } else {
        val = String(entry.rawValue);
      }
      tags.push({ tag: name, value: val });
    }
  }

  let gps: ExifMetadataReport['gps'] | undefined;
  if (gpsIfdOffset !== null) {
    const gpsEntries = parseIfdEntries(view, tiffStart, gpsIfdOffset, littleEndian);
    let latRef = 'N';
    let lonRef = 'E';
    let latArr: number[] | null = null;
    let lonArr: number[] | null = null;
    let altRef = 0;
    let altVal: number | undefined;
    let gpsDate = '';
    let gpsTime = '';

    for (const entry of gpsEntries) {
      if (entry.tagId === 1 && typeof entry.rawValue === 'string') latRef = entry.rawValue;
      else if (entry.tagId === 2 && Array.isArray(entry.rawValue)) latArr = entry.rawValue;
      else if (entry.tagId === 3 && typeof entry.rawValue === 'string') lonRef = entry.rawValue;
      else if (entry.tagId === 4 && Array.isArray(entry.rawValue)) lonArr = entry.rawValue;
      else if (entry.tagId === 5 && typeof entry.rawValue === 'number') altRef = entry.rawValue;
      else if (entry.tagId === 6 && typeof entry.rawValue === 'number') altVal = entry.rawValue;
      else if (entry.tagId === 7 && Array.isArray(entry.rawValue)) {
        gpsTime = entry.rawValue.map((n) => String(Math.floor(n)).padStart(2, '0')).join(':');
      } else if (entry.tagId === 29 && typeof entry.rawValue === 'string') {
        gpsDate = entry.rawValue;
      }
    }

    if (latArr && lonArr) {
      const latitude = dmsToDecimal(latArr, latRef);
      const longitude = dmsToDecimal(lonArr, lonRef);
      if (latitude !== null && longitude !== null) {
        gps = {
          latitude,
          longitude,
          ...(altVal !== undefined
            ? { altitudeMeters: Math.round((altRef === 1 ? -altVal : altVal) * 10) / 10 }
            : {}),
          ...(gpsDate || gpsTime ? { timestamp: `${gpsDate} ${gpsTime}`.trim() } : {}),
        };
      }
    }
  }

  return { tags, gps };
}

export async function inspectFileForensics(file: File): Promise<ExifMetadataReport> {
  const buf = await file.arrayBuffer();
  const bytes = new Uint8Array(buf);
  const view = new DataView(buf);
  const digest = await crypto.subtle.digest('SHA-256', buf);
  const sha256 = bytesToHex(new Uint8Array(digest));
  const magicSignature = detectMagicSignature(bytes);

  const exifTags: Array<{ tag: string; value: string }> = [];
  const notes: string[] = [];
  let dimensions: string | undefined;
  let gps: ExifMetadataReport['gps'] | undefined;

  // JPEG parser
  if (bytes.length >= 4 && bytes[0] === 0xff && bytes[1] === 0xd8) {
    let offset = 2;
    while (offset + 4 <= view.byteLength) {
      if (view.getUint8(offset) !== 0xff) break;
      const marker = view.getUint8(offset + 1);
      if (marker === 0xda || marker === 0xd9) break; // SOS / EOI
      if (marker === 0x00 || (marker >= 0xd0 && marker <= 0xd7)) {
        offset += 2;
        continue;
      }
      const segLen = view.getUint16(offset + 2, false);
      if (segLen < 2 || offset + 2 + segLen > view.byteLength) break;

      // SOF0 / SOF2 image dimensions
      if ((marker === 0xc0 || marker === 0xc2) && segLen >= 7) {
        const height = view.getUint16(offset + 5, false);
        const width = view.getUint16(offset + 7, false);
        dimensions = `${width} x ${height} px`;
      }

      // APP1 Exif
      if (marker === 0xe1 && segLen > 10) {
        const sig = readAscii(view, offset + 4, 6);
        if (sig === 'Exif') {
          const parsed = parseTiffExifBlock(view, offset + 10);
          exifTags.push(...parsed.tags);
          if (parsed.gps) gps = parsed.gps;
        }
      }
      offset += 2 + segLen;
    }
    if (exifTags.length === 0 && !gps) {
      notes.push('No EXIF APP1 metadata block found (camera metadata may be stripped).');
    }
  } else if (
    bytes.length >= 24 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47
  ) {
    // PNG chunk walker
    let offset = 8;
    while (offset + 12 <= view.byteLength) {
      const len = view.getUint32(offset, false);
      const chunkType = String.fromCharCode(
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
      );
      const dataStart = offset + 8;
      if (dataStart + len > view.byteLength) break;

      if (chunkType === 'IHDR' && len >= 13) {
        const w = view.getUint32(dataStart, false);
        const h = view.getUint32(dataStart + 4, false);
        dimensions = `${w} x ${h} px (PNG bitDepth=${bytes[dataStart + 8]})`;
      } else if (chunkType === 'tEXt' && len > 2) {
        const chunkBytes = bytes.slice(dataStart, dataStart + Math.min(len, 512));
        const nulIdx = chunkBytes.indexOf(0);
        if (nulIdx > 0) {
          const key = new TextDecoder().decode(chunkBytes.slice(0, nulIdx));
          const val = new TextDecoder().decode(chunkBytes.slice(nulIdx + 1));
          exifTags.push({ tag: `PNG:${key}`, value: val.slice(0, 140) });
        }
      } else if (chunkType === 'eXIf' && len > 8) {
        const parsed = parseTiffExifBlock(view, dataStart);
        exifTags.push(...parsed.tags);
        if (parsed.gps) gps = parsed.gps;
      } else if (chunkType === 'IEND') {
        break;
      }
      offset += 12 + len;
    }
    if (exifTags.length === 0) {
      notes.push('PNG file contains IHDR only (no tEXt or eXIf metadata chunks).');
    }
  } else if (
    bytes.length >= 16 &&
    String.fromCharCode(bytes[0], bytes[1], bytes[2], bytes[3]) === 'RIFF' &&
    String.fromCharCode(bytes[8], bytes[9], bytes[10], bytes[11]) === 'WEBP'
  ) {
    let offset = 12;
    while (offset + 8 <= view.byteLength) {
      const fourcc = String.fromCharCode(
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
      );
      const chunkLen = view.getUint32(offset + 4, true);
      const dataStart = offset + 8;
      if (fourcc === 'EXIF' && dataStart + chunkLen <= view.byteLength) {
        const sig = readAscii(view, dataStart, 6);
        const tiffOff = sig === 'Exif' ? dataStart + 6 : dataStart;
        const parsed = parseTiffExifBlock(view, tiffOff);
        exifTags.push(...parsed.tags);
        if (parsed.gps) gps = parsed.gps;
      }
      offset += 8 + chunkLen + (chunkLen % 2);
    }
  } else {
    notes.push('Non-EXIF file format; displaying file signature, size, and SHA-256 integrity hash.');
  }

  return {
    fileName: file.name,
    fileSizeBytes: file.size,
    mimeType: file.type || 'application/octet-stream',
    lastModified: new Date(file.lastModified).toISOString(),
    magicSignature,
    sha256,
    dimensions,
    exifTags,
    gps,
    notes,
  };
}

export function extractStringsFromBytes(
  fileName: string,
  bytes: Uint8Array,
  sha256: string,
  minLen = 4,
): StringsExtractionReport {
  const MAX_SCAN_BYTES = Math.min(bytes.length, 4 * 1024 * 1024); // cap at 4MB for mobile responsiveness
  const asciiList: string[] = [];
  const utf16List: string[] = [];

  // 1. Printable ASCII pass
  let cur: number[] = [];
  for (let i = 0; i < MAX_SCAN_BYTES; i++) {
    const b = bytes[i];
    if ((b >= 0x20 && b <= 0x7e) || b === 0x09) {
      cur.push(b);
    } else {
      if (cur.length >= minLen) {
        asciiList.push(String.fromCharCode(...cur));
      }
      cur = [];
    }
  }
  if (cur.length >= minLen) {
    asciiList.push(String.fromCharCode(...cur));
  }

  // 2. Printable UTF-16LE pass (common in PE/APK resources)
  let u16: number[] = [];
  for (let i = 0; i + 1 < MAX_SCAN_BYTES; i += 2) {
    const lo = bytes[i];
    const hi = bytes[i + 1];
    if (hi === 0 && lo >= 0x20 && lo <= 0x7e) {
      u16.push(lo);
    } else {
      if (u16.length >= minLen) {
        utf16List.push(String.fromCharCode(...u16));
      }
      u16 = [];
    }
  }
  if (u16.length >= minLen) {
    utf16List.push(String.fromCharCode(...u16));
  }

  const combined = [...asciiList, ...utf16List.map((s) => `[UTF16] ${s}`)];
  const iocSeen = new Set<string>();
  const interestingIocs: Array<{ kind: string; value: string }> = [];

  const addIoc = (kind: string, value: string) => {
    const key = `${kind}:${value}`;
    if (!iocSeen.has(key) && interestingIocs.length < 25) {
      iocSeen.add(key);
      interestingIocs.push({ kind, value });
    }
  };

  for (const line of combined) {
    const urls = line.match(/https?:\/\/[^\s"'<>)]{4,120}/gi);
    if (urls) urls.forEach((u) => addIoc('URL', u));

    const ips = line.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g);
    if (ips) ips.forEach((ip) => addIoc('IPv4', ip));

    const emails = line.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g);
    if (emails) emails.forEach((em) => addIoc('EMAIL', em));
  }

  const MAX_PREVIEW = 120;
  return {
    fileName,
    fileSizeBytes: bytes.length,
    sha256,
    asciiCount: asciiList.length,
    utf16Count: utf16List.length,
    interestingIocs,
    stringsPreview: combined.slice(0, MAX_PREVIEW),
    truncated: combined.length > MAX_PREVIEW,
  };
}

export async function inspectFileStrings(file: File, minLen = 4): Promise<StringsExtractionReport> {
  const buf = await file.arrayBuffer();
  const bytes = new Uint8Array(buf);
  const digest = await crypto.subtle.digest('SHA-256', buf);
  const sha256 = bytesToHex(new Uint8Array(digest));
  return extractStringsFromBytes(file.name, bytes, sha256, minLen);
}

function escapeCsvCell(value: unknown): string {
  const raw = value === null || value === undefined ? '' : String(value);
  const trimmed = raw.trimStart();
  // Neutralize spreadsheet formula injection including leading whitespace or control characters
  const needsEscape =
    trimmed.startsWith('=') ||
    trimmed.startsWith('+') ||
    trimmed.startsWith('-') ||
    trimmed.startsWith('@') ||
    (raw.length > 0 && raw.charCodeAt(0) < 32);
  const safe = needsEscape ? `'${raw}` : raw;
  if (/[",\n\r]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

export function downloadCsv(
  filename: string,
  headers: string[],
  rows: Array<Array<unknown>>,
  syntheticNotice = 'RED TEAM RECON — SYNTHETIC DEMONSTRATION EXPORT (NEXORA TECHNOLOGIES)',
): void {
  const lines = [
    `# ${syntheticNotice}`,
    headers.map(escapeCsvCell).join(','),
    ...rows.map((row) => row.map(escapeCsvCell).join(',')),
  ];
  const blob = new Blob([lines.join('\r\n')], { type: 'text/csv;charset=utf-8;' });
  triggerBlobDownload(blob, filename);
}

export function downloadJson(filename: string, payload: unknown): void {
  const wrapped = {
    notice: 'SYNTHETIC DEMONSTRATION DATA — NOT LIVE PRODUCTION TELEMETRY',
    exportedAt: new Date().toISOString(),
    data: payload,
  };
  const blob = new Blob([JSON.stringify(wrapped, null, 2)], {
    type: 'application/json;charset=utf-8;',
  });
  triggerBlobDownload(blob, filename);
}

function triggerBlobDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}

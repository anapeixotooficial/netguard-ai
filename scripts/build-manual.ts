import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { marked } from 'marked';

const EDGE_PATH = 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe';
const MANUAL_MD = path.resolve('docs/manual/manual.md');
const TMP_HTML = path.resolve('docs/manual/.tmp-manual.html');
const OUTPUT_PDF = path.resolve('docs/manual/Manual-de-Uso.pdf');

function buildHtmlDocument(bodyHtml: string): string {
  return `<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="UTF-8" />
  <title>Manual de Uso — NetGuard AI</title>
  <style>
    @page {
      size: A4;
      margin: 22mm 20mm 22mm 20mm;
    }
    body {
      font-family: "Segoe UI", Arial, sans-serif;
      color: #0f172a;
      font-size: 10.5pt;
      line-height: 1.55;
      margin: 0;
    }
    h1 {
      color: #0f172a;
      border-bottom: 3px solid #0284c7;
      padding-bottom: 8px;
      font-size: 20pt;
      margin-top: 0;
    }
    h2 {
      color: #0369a1;
      border-bottom: 1px solid #cbd5e1;
      padding-bottom: 4px;
      margin-top: 24px;
      font-size: 13.5pt;
      page-break-after: avoid;
    }
    h3 {
      color: #1e293b;
      font-size: 11.5pt;
      margin-top: 16px;
      page-break-after: avoid;
    }
    p, li {
      text-align: justify;
    }
    code {
      font-family: Consolas, "Courier New", monospace;
      background: #f1f5f9;
      padding: 1px 4px;
      border-radius: 3px;
      font-size: 9.2pt;
    }
    pre {
      background: #0f172a;
      color: #e2e8f0;
      padding: 12px 14px;
      border-radius: 6px;
      overflow-x: auto;
      font-size: 8.6pt;
      line-height: 1.45;
      page-break-inside: avoid;
    }
    pre code {
      background: transparent;
      color: inherit;
      padding: 0;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      margin: 14px 0;
      font-size: 9.5pt;
      page-break-inside: avoid;
    }
    th, td {
      border: 1px solid #cbd5e1;
      padding: 7px 9px;
      text-align: left;
    }
    th {
      background: #0f172a;
      color: #f8fafc;
    }
    tr:nth-child(even) td {
      background: #f8fafc;
    }
    hr {
      border: none;
      border-top: 1px solid #cbd5e1;
      margin: 18px 0;
    }
  </style>
</head>
<body>
${bodyHtml}
</body>
</html>`;
}

async function main(): Promise<void> {
  if (!fs.existsSync(EDGE_PATH)) {
    throw new Error(`Microsoft Edge não encontrado em: ${EDGE_PATH}`);
  }

  const mdContent = fs.readFileSync(MANUAL_MD, 'utf-8');
  const htmlBody = await marked.parse(mdContent);
  const fullHtml = buildHtmlDocument(htmlBody);

  fs.writeFileSync(TMP_HTML, fullHtml, 'utf-8');

  const fileUrl = pathToFileURL(TMP_HTML).href;
  execFileSync(
    EDGE_PATH,
    [
      '--headless',
      '--disable-gpu',
      '--no-sandbox',
      '--no-pdf-header-footer',
      `--print-to-pdf=${OUTPUT_PDF}`,
      fileUrl,
    ],
    { stdio: 'pipe' },
  );

  if (fs.existsSync(TMP_HTML)) {
    fs.unlinkSync(TMP_HTML);
  }

  const pdfBuffer = fs.readFileSync(OUTPUT_PDF);
  const header = pdfBuffer.subarray(0, 5).toString('ascii');
  if (header !== '%PDF-') {
    throw new Error(`Arquivo gerado não possui cabeçalho %PDF- válido (recebido: ${header}).`);
  }

  const pageMatches = pdfBuffer.toString('latin1').match(/\/Type\s*\/Page\b/g) ?? [];
  const pageCount = pageMatches.length;

  console.log(`[OK] Manual PDF gerado: ${OUTPUT_PDF}`);
  console.log(`     Tamanho: ${pdfBuffer.length} bytes | Páginas detectadas: ${pageCount}`);

  if (pageCount < 4) {
    throw new Error(`Manual PDF deve ter >= 4 páginas (encontradas: ${pageCount}).`);
  }
}

main().catch((err) => {
  console.error('Erro ao gerar Manual PDF:', err);
  process.exit(1);
});

import React, { useState } from 'react';
import { Check, Copy, FilePlus2 } from 'lucide-react';

interface TerminalMarkdownProps {
  text: string;
  onSaveCode?: (code: string, lang: string) => void;
}

function renderInline(line: string): React.ReactNode[] {
  const parts: React.ReactNode[] = [];
  const tokenRegex =
    /(\*\*[^*]+\*\*|`[^`]+`|\[CRITICAL\]|\[HIGH\]|\[MEDIUM\]|\[LOW\]|\[INFO\]|\[PASS\]|\[MISS\]|\[WARN\])/g;

  let lastIndex = 0;
  let match: RegExpExecArray | null;
  let keyIdx = 0;

  while ((match = tokenRegex.exec(line)) !== null) {
    if (match.index > lastIndex) {
      parts.push(line.slice(lastIndex, match.index));
    }
    const token = match[0];
    if (token.startsWith('**') && token.endsWith('**')) {
      parts.push(
        <strong key={keyIdx++} className="font-semibold text-[#b8e0c6]">
          {token.slice(2, -2)}
        </strong>,
      );
    } else if (token.startsWith('`') && token.endsWith('`')) {
      parts.push(
        <code
          key={keyIdx++}
          className="bg-[#0a100d] px-1.5 py-0.5 text-[#b8e0c6] border border-[#3b5246]"
        >
          {token.slice(1, -1)}
        </code>,
      );
    } else if (token === '[CRITICAL]' || token === '[HIGH]' || token === '[MISS]') {
      parts.push(
        <span key={keyIdx++} className="font-bold text-[#c77979]">
          {token}
        </span>,
      );
    } else if (token === '[MEDIUM]' || token === '[WARN]') {
      parts.push(
        <span key={keyIdx++} className="font-bold text-[#c4ad6e]">
          {token}
        </span>,
      );
    } else if (token === '[LOW]' || token === '[PASS]') {
      parts.push(
        <span key={keyIdx++} className="font-bold text-[#a8d5ba]">
          {token}
        </span>,
      );
    } else if (token === '[INFO]') {
      parts.push(
        <span key={keyIdx++} className="font-bold text-[#b8e0c6]">
          {token}
        </span>,
      );
    }
    lastIndex = tokenRegex.lastIndex;
  }

  if (lastIndex < line.length) {
    parts.push(line.slice(lastIndex));
  }
  return parts;
}

function CodeFenceBlock({
  lang,
  code,
  onSaveCode,
}: {
  lang: string;
  code: string;
  onSaveCode?: (code: string, lang: string) => void;
}) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      // ignore clipboard errors
    }
  };

  return (
    <div className="my-2 border border-[#3b5246] bg-[#040706] overflow-hidden">
      <div className="flex items-center justify-between px-3 py-1.5 border-b border-[#3b5246] bg-[#090f0c] text-xs text-[#89ae97]">
        <span>{lang || 'snippet'}</span>
        <div className="flex items-center gap-2">
          {onSaveCode && (
            <button
              type="button"
              onClick={() => onSaveCode(code, lang)}
              className="inline-flex items-center gap-1 px-2 py-1 border border-transparent hover:border-[#3b5246] hover:bg-[#0d1511] text-[#b8e0c6] transition-colors cursor-pointer"
              title="Save code block to Virtual File System"
            >
              <FilePlus2 className="w-3.5 h-3.5" />
              <span>Save</span>
            </button>
          )}
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1 px-2 py-1 border border-transparent hover:border-[#3b5246] hover:bg-[#0d1511] text-[#a8d5ba] transition-colors cursor-pointer"
          >
            {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
            <span>{copied ? 'Copied' : 'Copy'}</span>
          </button>
        </div>
      </div>
      <pre className="p-3 text-xs sm:text-[13px] leading-relaxed overflow-x-auto text-[#a8d5ba] whitespace-pre">
        <code>{code}</code>
      </pre>
    </div>
  );
}

function isTableSeparatorLine(line: string): boolean {
  const trimmed = line.trim();
  if (!trimmed.includes('|') || !trimmed.includes('-')) return false;
  return /^\|?(?:\s*:?-{2,}:?\s*\|)+\s*(?:\s*:?-{2,}:?\s*)?\|?$/.test(trimmed);
}

function parseTableCells(line: string): string[] {
  let trimmed = line.trim();
  if (trimmed.startsWith('|')) trimmed = trimmed.slice(1);
  if (trimmed.endsWith('|') && !trimmed.endsWith('\\|')) trimmed = trimmed.slice(0, -1);

  const cells: string[] = [];
  let current = '';
  for (let i = 0; i < trimmed.length; i++) {
    if (trimmed[i] === '\\' && trimmed[i + 1] === '|') {
      current += '|';
      i++;
    } else if (trimmed[i] === '|') {
      cells.push(current.trim());
      current = '';
    } else {
      current += trimmed[i];
    }
  }
  cells.push(current.trim());
  return cells;
}

export const TerminalMarkdown: React.FC<TerminalMarkdownProps> = ({ text, onSaveCode }) => {
  const segments: Array<{ type: 'text' | 'code'; content: string; lang?: string }> = [];
  const fenceRegex = /```([a-zA-Z0-9_+-]*)[ \t]*\r?\n([\s\S]*?)(?:```[ \t]*(?=\r?\n|$)|$)/g;
  let lastIdx = 0;
  let match: RegExpExecArray | null;

  while ((match = fenceRegex.exec(text)) !== null) {
    if (match.index > lastIdx) {
      segments.push({ type: 'text', content: text.slice(lastIdx, match.index) });
    }
    segments.push({
      type: 'code',
      lang: match[1] || 'text',
      content: match[2].replace(/\r?\n?`{1,2}$/, '').replace(/\r?\n$/, ''),
    });
    lastIdx = fenceRegex.lastIndex;
  }

  if (lastIdx < text.length) {
    segments.push({ type: 'text', content: text.slice(lastIdx) });
  }

  return (
    <div className="space-y-1.5 text-[13px] sm:text-sm leading-relaxed break-words phosphor-text">
      {segments.map((seg, sIdx) => {
        if (seg.type === 'code') {
          return (
            <CodeFenceBlock
              key={sIdx}
              lang={seg.lang || 'text'}
              code={seg.content}
              onSaveCode={onSaveCode}
            />
          );
        }

        const lines = seg.content.split(/\r?\n/);
        const renderedNodes: React.ReactNode[] = [];

        for (let lIdx = 0; lIdx < lines.length; lIdx++) {
          const line = lines[lIdx];
          const trimmed = line.trim();
          if (!trimmed) {
            renderedNodes.push(<div key={lIdx} className="h-1.5" />);
            continue;
          }

          if (
            trimmed.includes('|') &&
            lIdx + 1 < lines.length &&
            isTableSeparatorLine(lines[lIdx + 1])
          ) {
            const headers = parseTableCells(line);
            const bodyRows: string[][] = [];
            let rowIdx = lIdx + 2;
            while (
              rowIdx < lines.length &&
              lines[rowIdx].trim() !== '' &&
              lines[rowIdx].includes('|') &&
              !isTableSeparatorLine(lines[rowIdx])
            ) {
              bodyRows.push(parseTableCells(lines[rowIdx]));
              rowIdx++;
            }
            const colCount = Math.max(headers.length, ...bodyRows.map((r) => r.length));
            renderedNodes.push(
              <div
                key={`table-${lIdx}`}
                className="my-2 overflow-x-auto border border-[#3b5246] bg-[#040706]"
              >
                <table className="w-full border-collapse text-left text-xs sm:text-[13px]">
                  <thead>
                    <tr className="border-b border-[#3b5246] bg-[#090f0c]">
                      {Array.from({ length: colCount }).map((_, cIdx) => (
                        <th
                          key={cIdx}
                          className="px-2.5 py-1.5 font-bold text-[#b8e0c6] border-r last:border-r-0 border-[#25362d] whitespace-nowrap"
                        >
                          {renderInline(headers[cIdx] ?? '')}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#25362d]">
                    {bodyRows.map((row, rIdx) => (
                      <tr key={rIdx} className="hover:bg-[#08100c]">
                        {Array.from({ length: colCount }).map((_, cIdx) => (
                          <td
                            key={cIdx}
                            className="px-2.5 py-1.5 text-[#98c3a8] border-r last:border-r-0 border-[#25362d] align-top"
                          >
                            {renderInline(row[cIdx] ?? '')}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>,
            );
            lIdx = rowIdx - 1;
            continue;
          }

          if (trimmed.startsWith('### ')) {
            renderedNodes.push(
              <div key={lIdx} className="text-[#b8e0c6] font-semibold pt-1.5">
                {renderInline(trimmed.slice(4))}
              </div>,
            );
            continue;
          }
          if (trimmed.startsWith('## ')) {
            renderedNodes.push(
              <div
                key={lIdx}
                className="text-[#b8e0c6] font-bold text-sm sm:text-[15px] pt-2 border-b border-[#3b5246] pb-0.5"
              >
                {renderInline(trimmed.slice(3))}
              </div>,
            );
            continue;
          }
          if (trimmed.startsWith('# ')) {
            renderedNodes.push(
              <div key={lIdx} className="text-[#c8ebd4] font-bold text-base pt-2">
                {renderInline(trimmed.slice(2))}
              </div>,
            );
            continue;
          }
          if (/^[-*]\s+/.test(trimmed)) {
            renderedNodes.push(
              <div key={lIdx} className="pl-3 flex gap-2 text-[#98c3a8]">
                <span className="text-[#a8d5ba] shrink-0">&gt;</span>
                <span className="min-w-0 flex-1">{renderInline(trimmed.replace(/^[-*]\s+/, ''))}</span>
              </div>,
            );
            continue;
          }
          if (/^\d+\.\s+/.test(trimmed)) {
            const numMatch = trimmed.match(/^(\d+\.)\s+(.*)$/);
            if (numMatch) {
              renderedNodes.push(
                <div key={lIdx} className="pl-3 flex gap-2 text-[#98c3a8]">
                  <span className="text-[#b8e0c6] tabular-nums shrink-0">{numMatch[1]}</span>
                  <span className="min-w-0 flex-1">{renderInline(numMatch[2])}</span>
                </div>,
              );
              continue;
            }
          }

          renderedNodes.push(
            <div key={lIdx} className="text-[#98c3a8]">
              {renderInline(line)}
            </div>,
          );
        }

        return (
          <div key={sIdx} className="space-y-1">
            {renderedNodes}
          </div>
        );
      })}
    </div>
  );
};

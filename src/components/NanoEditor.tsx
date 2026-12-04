import React, { useEffect, useRef, useState } from 'react';
import { Play, Save, Undo2, X } from 'lucide-react';
import { detectLanguageFromFilename } from '../utils/codeRunner.ts';
import { vintageAudio } from '../utils/vintageAudio.ts';

interface NanoEditorProps {
  initialFilename: string;
  initialContent: string;
  onSave: (filename: string, content: string) => void;
  onSaveAndRun: (filename: string, content: string) => void;
  onClose: () => void;
}

const MOBILE_TOKENS = [
  { label: 'TAB', insert: '  ', title: 'Indent' },
  { label: '()', insert: '()', cursorOffset: 1 },
  { label: '{}', insert: '{}', cursorOffset: 1 },
  { label: '[]', insert: '[]', cursorOffset: 1 },
  { label: ';', insert: ';' },
  { label: '""', insert: '""', cursorOffset: 1 },
  { label: "''", insert: "''", cursorOffset: 1 },
  { label: '->', insert: '->' },
  { label: '=', insert: ' = ' },
  { label: '#', insert: '# ' },
  { label: '//', insert: '// ' },
];

export const NanoEditor: React.FC<NanoEditorProps> = ({
  initialFilename,
  initialContent,
  onSave,
  onSaveAndRun,
  onClose,
}) => {
  const [filename, setFilename] = useState(initialFilename);
  const [content, setContent] = useState(initialContent);
  const [historyStack, setHistoryStack] = useState<string[]>([initialContent]);
  const [dirty, setDirty] = useState(false);
  const [confirmExit, setConfirmExit] = useState(false);
  const [savedNotice, setSavedNotice] = useState(false);

  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const gutterRef = useRef<HTMLDivElement>(null);

  const detectedLang = detectLanguageFromFilename(filename);
  const isPython = detectedLang?.id === 'python';
  const isRunnable = Boolean(detectedLang);
  const lineCount = Math.max(1, content.split('\n').length);

  useEffect(() => {
    textareaRef.current?.focus();
  }, []);

  const syncScroll = () => {
    if (textareaRef.current && gutterRef.current) {
      gutterRef.current.scrollTop = textareaRef.current.scrollTop;
    }
  };

  const pushHistory = (nextText: string) => {
    setContent(nextText);
    setDirty(true);
    setConfirmExit(false);
    setHistoryStack((prev) => (prev[prev.length - 1] === nextText ? prev : [...prev.slice(-30), nextText]));
  };

  const handleUndo = () => {
    if (historyStack.length <= 1) return;
    vintageAudio.playKeyClick();
    const nextStack = historyStack.slice(0, -1);
    const prevVal = nextStack[nextStack.length - 1];
    setHistoryStack(nextStack);
    setContent(prevVal);
    setDirty(true);
  };

  const insertToken = (rawInsert: string, cursorOffset = 0) => {
    vintageAudio.playKeyClick();
    const el = textareaRef.current;
    const insertStr = rawInsert === '  ' && isPython ? '    ' : rawInsert;
    if (!el) {
      pushHistory(content + insertStr);
      return;
    }
    const start = el.selectionStart;
    const end = el.selectionEnd;
    const next = content.slice(0, start) + insertStr + content.slice(end);
    pushHistory(next);
    requestAnimationFrame(() => {
      el.focus();
      const pos = cursorOffset > 0 ? start + insertStr.length - cursorOffset : start + insertStr.length;
      el.setSelectionRange(pos, pos);
    });
  };

  const handleSave = () => {
    vintageAudio.playKeyClick(true);
    const cleanName = filename.trim() || 'untitled.py';
    onSave(cleanName, content);
    setDirty(false);
    setSavedNotice(true);
    setTimeout(() => setSavedNotice(false), 1500);
  };

  const handleRun = () => {
    vintageAudio.playKeyClick(true);
    const cleanName = filename.trim() || 'untitled.py';
    onSaveAndRun(cleanName, content);
  };

  const handleRequestClose = () => {
    vintageAudio.playKeyClick();
    if (dirty) {
      setConfirmExit(true);
    } else {
      onClose();
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
      e.preventDefault();
      handleSave();
      return;
    }
    if (e.key === 'Tab') {
      e.preventDefault();
      insertToken('  ');
      return;
    }
    if (!e.ctrlKey && !e.metaKey && !e.altKey) {
      vintageAudio.playKeyClick(e.key === 'Enter');
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex flex-col bg-[#050807] text-[#98c3a8] font-mono"
      role="dialog"
      aria-modal="true"
      aria-label="SuJu Nano Mobile Code Editor"
    >
      {/* Top Editor Header */}
      <div className="flex items-center justify-between gap-2 px-3 py-2 border-b border-[#3b5246] bg-[#080d0b]">
        <div className="flex items-center gap-2 min-w-0 flex-1">
          <span className="text-xs font-bold text-[#b8e0c6] shrink-0">NANO</span>
          <input
            type="text"
            value={filename}
            onChange={(e) => {
              setFilename(e.target.value);
              setDirty(true);
            }}
            aria-label="Filename"
            spellCheck={false}
            className="min-w-0 flex-1 max-w-[200px] min-h-[38px] bg-[#050807] border border-[#3b5246] px-2.5 text-sm text-[#b8e0c6] focus:outline-none focus:border-[#a8d5ba] rounded-none"
          />
          <span className="hidden sm:inline-block px-1.5 py-0.5 border border-[#3b5246] bg-[#050807] text-[10px] font-bold text-[#a8d5ba] shrink-0">
            {detectedLang ? detectedLang.shortTag : 'TEXT'}
          </span>
          {dirty && <span className="text-xs text-[#c4ad6e] shrink-0">*MOD</span>}
          {savedNotice && <span className="text-xs text-[#a8d5ba] shrink-0">[SAVED]</span>}
        </div>

        <div className="flex items-center gap-1.5 shrink-0">
          {isRunnable && (
            <button
              type="button"
              onClick={handleRun}
              className="min-h-[44px] px-3 inline-flex items-center gap-1.5 bg-[#0a110e] border border-[#3b5246] text-xs font-semibold text-[#b8e0c6] hover:border-[#a8d5ba] transition-colors cursor-pointer whitespace-nowrap"
            >
              <Play className="w-3.5 h-3.5" />
              <span>RUN</span>
            </button>
          )}
          <button
            type="button"
            onClick={handleSave}
            className="min-h-[44px] px-3 inline-flex items-center gap-1.5 border border-[#a8d5ba] bg-[#142019] text-[#b8e0c6] text-xs font-bold hover:bg-[#1c2d23] transition-colors cursor-pointer whitespace-nowrap"
          >
            <Save className="w-3.5 h-3.5" />
            <span>SAVE</span>
          </button>
          <button
            type="button"
            onClick={handleRequestClose}
            className="min-h-[44px] min-w-[44px] flex items-center justify-center border border-[#26352d] bg-[#050807] text-[#6d8575] hover:text-[#a86464] transition-colors cursor-pointer"
            aria-label="Exit editor"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Inline Unsaved Confirmation Bar */}
      {confirmExit && (
        <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 bg-[#120e09] border-b border-[#6b5835] text-xs">
          <span className="text-[#a8945c]">Unsaved changes in {filename}.</span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => {
                onSave(filename.trim() || 'untitled.py', content);
                onClose();
              }}
              className="min-h-[36px] px-3 border border-[#7fa88a] bg-[#142019] text-[#c2dec9] font-semibold cursor-pointer"
            >
              SAVE &amp; EXIT
            </button>
            <button
              type="button"
              onClick={onClose}
              className="min-h-[36px] px-3 border border-[#6e3b3b] text-[#a86464] cursor-pointer"
            >
              DISCARD
            </button>
            <button
              type="button"
              onClick={() => setConfirmExit(false)}
              className="min-h-[36px] px-3 border border-[#26352d] text-[#88b393] cursor-pointer"
            >
              KEEP EDITING
            </button>
          </div>
        </div>
      )}

      {/* Code Canvas with Synced Line Numbers */}
      <div className="flex-1 flex min-h-0 overflow-hidden bg-[#050807]">
        <div
          ref={gutterRef}
          aria-hidden="true"
          className="w-11 sm:w-12 py-3 pr-2 text-right select-none overflow-hidden bg-[#070b0a] border-r border-[#26352d] text-xs leading-6 text-[#465c4e] tabular-nums shrink-0"
        >
          {Array.from({ length: lineCount }, (_, i) => (
            <div key={i}>{i + 1}</div>
          ))}
        </div>
        <textarea
          ref={textareaRef}
          value={content}
          onChange={(e) => pushHistory(e.target.value)}
          onScroll={syncScroll}
          onKeyDown={handleKeyDown}
          spellCheck={false}
          autoCapitalize="none"
          autoCorrect="off"
          aria-label="Code editor content"
          className="flex-1 w-full h-full p-3 bg-[#050807] text-[#99bfa3] text-sm leading-6 resize-none focus:outline-none terminal-scroll whitespace-pre overflow-x-auto phosphor-text"
        />
      </div>

      {/* Mobile Programmer Toolbar */}
      <div className="flex items-center gap-1.5 px-2.5 py-2 border-t border-[#26352d] bg-[#080d0b] overflow-x-auto no-scrollbar">
        <button
          type="button"
          onClick={handleUndo}
          disabled={historyStack.length <= 1}
          className="min-h-[40px] px-3 inline-flex items-center gap-1 border border-[#26352d] bg-[#050807] text-xs text-[#9ec4a8] disabled:opacity-40 shrink-0 cursor-pointer"
          title="Undo"
        >
          <Undo2 className="w-3.5 h-3.5" />
          <span>UNDO</span>
        </button>
        {MOBILE_TOKENS.map((tok) => (
          <button
            key={tok.label}
            type="button"
            onClick={() => insertToken(tok.insert, tok.cursorOffset)}
            className="min-h-[40px] min-w-[42px] px-2.5 border border-[#26352d] bg-[#050807] hover:bg-[#0d1511] active:bg-[#17241c] text-xs font-semibold text-[#88b393] shrink-0 cursor-pointer"
          >
            {tok.label}
          </button>
        ))}
      </div>
    </div>
  );
};

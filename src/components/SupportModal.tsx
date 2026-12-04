import React, { useEffect, useState } from 'react';
import { Check, Copy, Heart, QrCode, ShieldCheck, Sparkles, X } from 'lucide-react';
import QRCode from 'qrcode';
import { vintageAudio } from '../utils/vintageAudio.ts';

interface SupportModalProps {
  onClose: () => void;
  isAutoPrompt?: boolean;
}

const UPI_ID = '6299214017-3@ibl';
const BENEFICIARY_NAME = 'SUMIT KUMAR';
const UPI_PAYMENT_URI = `upi://pay?pa=${encodeURIComponent(UPI_ID)}&pn=${encodeURIComponent(BENEFICIARY_NAME)}&cu=INR`;

export const SupportModal: React.FC<SupportModalProps> = ({ onClose, isAutoPrompt = false }) => {
  const [copied, setCopied] = useState<boolean>(false);
  const [qrDataUrl, setQrDataUrl] = useState<string>('');

  useEffect(() => {
    QRCode.toDataURL(UPI_PAYMENT_URI, {
      width: 220,
      margin: 1,
      color: {
        dark: '#050a07',
        light: '#ffffff',
      },
      errorCorrectionLevel: 'M',
    })
      .then((url) => setQrDataUrl(url))
      .catch((err) => {
        console.error('Failed to generate UPI QR code', err);
      });
  }, []);

  const handleCopyUpi = async () => {
    vintageAudio.playKeyClick(true);
    try {
      await navigator.clipboard.writeText(UPI_ID);
      setCopied(true);
      setTimeout(() => setCopied(false), 2500);
    } catch {
      const ta = document.createElement('textarea');
      ta.value = UPI_ID;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
      setCopied(true);
      setTimeout(() => setCopied(false), 2500);
    }
  };

  const handleDismiss = () => {
    vintageAudio.playKeyClick();
    onClose();
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-end sm:items-center justify-center bg-black/85 p-0 sm:p-4 font-mono animate-fade-in"
      role="dialog"
      aria-modal="true"
      aria-label="Community Support & UPI Contribution"
    >
      <div className="w-full sm:max-w-xl max-h-[92dvh] flex flex-col bg-[#050807] border border-[#26352d] rounded-none overflow-hidden shadow-2xl">
        {/* Modal Header */}
        <div className="flex items-center justify-between px-4 py-3 border-b border-[#26352d] bg-[#080d0b]">
          <div className="flex items-center gap-2.5 min-w-0">
            <Heart className="w-4 h-4 text-[#e8a2b5] fill-[#e8a2b5]/20 shrink-0" />
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <h2 className="text-sm sm:text-base font-bold text-[#e8a2b5] truncate tracking-wide">
                  COMMUNITY SUPPORT &amp; CONTRIBUTION
                </h2>
                {isAutoPrompt && (
                  <span className="text-[10px] px-1.5 py-0.5 border border-[#88b393]/40 text-[#88b393] bg-[#0c1611]">
                    APPRECIATION
                  </span>
                )}
              </div>
              <p className="text-xs text-[#647a6b] truncate">
                100% Free &amp; Open-Source Cybersecurity Workstation · Built in India
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={handleDismiss}
            className="min-h-[44px] min-w-[44px] flex items-center justify-center border border-[#26352d] bg-[#050807] text-[#7fa88a] hover:text-[#b7d4be] hover:bg-[#0d1511] transition-colors cursor-pointer"
            aria-label="Close modal"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Content Body */}
        <div className="flex-1 overflow-y-auto terminal-scroll p-4 space-y-4 text-xs sm:text-sm">
          {/* Mission Statement */}
          <div className="border border-[#26352d] bg-[#070b09] p-3.5 space-y-2">
            <div className="flex items-center gap-1.5 text-xs text-[#a8c9b0] font-bold">
              <Sparkles className="w-3.5 h-3.5 text-[#e8a2b5]" />
              <span>SUPPORT OUR MISSION</span>
            </div>
            <p className="text-xs sm:text-[13px] leading-relaxed text-[#98bfa5]">
              SuJu Term is built in India as a{' '}
              <strong className="text-[#c8ead4] font-semibold">100% free &amp; open-source</strong>{' '}
              cybersecurity workstation for students and ethical researchers worldwide. If this
              project helped you learn or build faster, consider supporting our mission to keep it
              free for everyone.
            </p>
            <div className="flex items-center gap-2 pt-1 text-[11px] text-[#5e7a68]">
              <ShieldCheck className="w-3.5 h-3.5 text-[#7fa88a] shrink-0" />
              <span>Zero paywalls · Zero tracker ads · No subscriptions required</span>
            </div>
          </div>

          {/* UPI Details & QR Section */}
          <div className="border border-[#26352d] bg-[#070b09] p-3.5 space-y-3.5">
            <div className="flex flex-col sm:flex-row items-center sm:items-start gap-4">
              {/* High-contrast Scannable QR Code */}
              <div className="flex flex-col items-center gap-1.5 shrink-0">
                <div className="p-2 bg-white border border-[#3b5246] rounded-none shadow-sm">
                  {qrDataUrl ? (
                    <img
                      src={qrDataUrl}
                      alt="UPI Payment QR Code for SUMIT KUMAR"
                      width={170}
                      height={170}
                      className="block w-[170px] h-[170px] rendering-pixelated"
                    />
                  ) : (
                    <div className="w-[170px] h-[170px] flex items-center justify-center text-black/50 text-xs font-mono">
                      Generating QR...
                    </div>
                  )}
                </div>
                <span className="text-[10px] text-[#647a6b] tracking-wider text-center flex items-center gap-1">
                  <QrCode className="w-3 h-3 text-[#88b393]" />
                  <span>SCAN WITH ANY UPI APP</span>
                </span>
              </div>

              {/* UPI Beneficiary & One-Click Copy */}
              <div className="flex-1 w-full space-y-3.5 min-w-0 flex flex-col justify-center">
                <div>
                  <div className="text-[10px] tracking-wider text-[#647a6b] font-semibold">
                    BENEFICIARY
                  </div>
                  <div className="text-sm font-bold text-[#c8ead4] tracking-wide mt-0.5">
                    {BENEFICIARY_NAME}
                  </div>
                </div>

                <div>
                  <div className="text-[10px] tracking-wider text-[#647a6b] font-semibold mb-1">
                    UPI ID
                  </div>
                  <div className="flex items-center gap-1.5">
                    <div className="flex-1 min-w-0 px-2.5 py-2 border border-[#26352d] bg-[#050807] text-[#c8ead4] font-mono text-xs sm:text-sm font-bold select-all truncate">
                      {UPI_ID}
                    </div>
                    <button
                      type="button"
                      onClick={() => void handleCopyUpi()}
                      className={`min-h-[40px] px-3 inline-flex items-center gap-1.5 border text-xs font-bold transition-all cursor-pointer shrink-0 ${
                        copied
                          ? 'border-[#88b393] bg-[#122319] text-[#b8e0c6]'
                          : 'border-[#3b5246] bg-[#09110d] text-[#a8c9b0] hover:border-[#88b393] hover:text-[#c8ead4]'
                      }`}
                      title="Copy UPI ID to clipboard"
                    >
                      {copied ? (
                        <>
                          <Check className="w-3.5 h-3.5 text-[#88b393]" />
                          <span>Copied!</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3.5 h-3.5" />
                          <span>Copy UPI ID</span>
                        </>
                      )}
                    </button>
                  </div>
                </div>

                <div className="text-[11px] text-[#71917d] leading-relaxed">
                  Open PhonePe, Google Pay, Paytm, or BHIM to scan the QR code or send payment directly to{' '}
                  <span className="text-[#c8ead4] font-semibold">{UPI_ID}</span>.
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* Modal Footer */}
        <div className="flex items-center justify-between gap-2 px-4 py-3 border-t border-[#26352d] bg-[#080d0b]">
          <span className="text-[11px] text-[#556e5f] hidden sm:inline">
            Thank you for being part of the SuJu Term community!
          </span>
          <button
            type="button"
            onClick={handleDismiss}
            className="w-full sm:w-auto min-h-[38px] px-4 border border-[#3b5246] bg-[#09110d] text-xs font-bold text-[#a8c9b0] hover:border-[#88b393] hover:text-[#c8ead4] hover:bg-[#122319] transition-colors cursor-pointer"
          >
            {isAutoPrompt ? 'DISMISS / MAYBE LATER' : '[CLOSE]'}
          </button>
        </div>
      </div>
    </div>
  );
};

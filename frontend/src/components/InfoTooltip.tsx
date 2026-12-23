import React, { useState } from "react";
import { ArrowRight, CheckCircle2, Info } from "lucide-react";

interface InfoTooltipProps {
  text: string;
  align?: "left" | "right";
}

export function InfoTooltip({ text, align = "left" }: InfoTooltipProps) {
  const [open, setOpen] = useState(false);

  return (
    <span
      className="relative inline-flex items-center align-middle"
      onMouseEnter={() => setOpen(true)}
      onMouseLeave={() => setOpen(false)}
    >
      <button
        type="button"
        onFocus={() => setOpen(true)}
        onBlur={() => setOpen(false)}
        onClick={(e) => {
          e.preventDefault();
          setOpen((v) => !v);
        }}
        aria-label={text}
        className="inline-flex items-center justify-center w-4 h-4 rounded-full text-[#5C6B7A] hover:text-[#1F5BF0] focus:outline-none focus:text-[#1F5BF0] transition-colors"
      >
        <Info className="w-3.5 h-3.5" strokeWidth={1.75} />
      </button>
      {open && (
        <span
          role="tooltip"
          className={`absolute bottom-full mb-2 z-50 w-64 p-2.5 text-[11px] leading-relaxed font-normal text-white bg-[#0B1B29] border border-slate-700 rounded-[2px] shadow-lg pointer-events-none ${
            align === "right" ? "right-0" : "left-0"
          }`}
        >
          {text}
        </span>
      )}
    </span>
  );
}

interface FieldLabelProps {
  label: React.ReactNode;
  tooltip: string;
  required?: boolean;
  htmlFor?: string;
  size?: "sm" | "xs";
  rightExtra?: React.ReactNode;
}

export function FieldLabel({
  label,
  tooltip,
  required = false,
  htmlFor,
  size = "sm",
  rightExtra,
}: FieldLabelProps) {
  return (
    <div className="flex items-center justify-between gap-2 mb-1.5">
      <label
        htmlFor={htmlFor}
        className={`inline-flex items-center gap-1.5 font-medium text-[#2B2828] ${
          size === "xs" ? "text-xs" : "text-sm"
        }`}
      >
        <span>
          {label}
          {required && <span className="text-[#1F5BF0] ml-0.5">*</span>}
        </span>
        <InfoTooltip text={tooltip} />
      </label>
      {rightExtra}
    </div>
  );
}

interface StepNextBarProps {
  completedTitle: string;
  description: string;
  nextLabel: string;
  onNext: () => void;
}

export function StepNextBar({ completedTitle, description, nextLabel, onNext }: StepNextBarProps) {
  return (
    <div className="gp-card border-[#059669]/30 bg-[#ECFDF5]/60 p-4 sm:p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
      <div className="flex items-start gap-3">
        <CheckCircle2 className="w-5 h-5 text-[#059669] shrink-0 mt-0.5" strokeWidth={1.75} />
        <div>
          <p className="text-sm font-bold text-[#0B1B29]">{completedTitle}</p>
          <p className="text-xs text-[#5C6B7A] mt-0.5">{description}</p>
        </div>
      </div>
      <button type="button" onClick={onNext} className="gp-btn-primary shrink-0">
        {nextLabel}
        <ArrowRight className="w-4 h-4" strokeWidth={1.75} />
      </button>
    </div>
  );
}

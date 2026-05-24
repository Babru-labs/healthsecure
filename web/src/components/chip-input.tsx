"use client";

import * as React from "react";
import { X } from "lucide-react";

import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";

interface ChipInputProps {
  value: string[];
  onChange: (next: string[]) => void;
  placeholder?: string;
  /** Optional per-chip validator; rejects with a message we show below. */
  validate?: (chip: string) => string | null;
  id?: string;
  className?: string;
}

/**
 * Tag-style multi-value input. Press Enter or comma to commit a chip.
 * Backspace on an empty input pops the last chip. Duplicates are
 * silently coalesced — common UX for things like "scope hosts".
 */
export function ChipInput({
  value,
  onChange,
  placeholder,
  validate,
  id,
  className,
}: ChipInputProps) {
  const [draft, setDraft] = React.useState("");
  const [error, setError] = React.useState<string | null>(null);

  const addChip = (raw: string) => {
    const chip = raw.trim();
    if (!chip) return;
    if (value.includes(chip)) {
      setDraft("");
      return;
    }
    if (validate) {
      const msg = validate(chip);
      if (msg) {
        setError(msg);
        return;
      }
    }
    onChange([...value, chip]);
    setDraft("");
    setError(null);
  };

  const removeChip = (idx: number) =>
    onChange(value.filter((_, i) => i !== idx));

  const handleKey: React.KeyboardEventHandler<HTMLInputElement> = (e) => {
    if (e.key === "Enter" || e.key === ",") {
      e.preventDefault();
      addChip(draft);
      return;
    }
    if (e.key === "Backspace" && draft === "" && value.length > 0) {
      removeChip(value.length - 1);
    }
  };

  return (
    <div className={cn("space-y-1", className)}>
      <div className="flex flex-wrap items-center gap-1.5 rounded-md border border-input bg-background p-1.5">
        {value.map((chip, idx) => (
          <span
            key={`${chip}-${idx}`}
            className="inline-flex items-center gap-1 rounded bg-slate-100 px-1.5 py-0.5 text-xs"
          >
            <span className="font-mono">{chip}</span>
            <button
              type="button"
              onClick={() => removeChip(idx)}
              aria-label={`Remove ${chip}`}
              className="text-slate-500 hover:text-slate-900"
            >
              <X className="h-3 w-3" />
            </button>
          </span>
        ))}
        <Input
          id={id}
          type="text"
          value={draft}
          onChange={(e) => {
            setDraft(e.target.value);
            setError(null);
          }}
          onKeyDown={handleKey}
          onBlur={() => addChip(draft)}
          placeholder={value.length === 0 ? placeholder : undefined}
          className="h-7 flex-1 min-w-[120px] border-0 px-1 shadow-none focus-visible:ring-0 focus-visible:ring-offset-0"
        />
      </div>
      {error ? (
        <p className="text-xs text-destructive">{error}</p>
      ) : (
        <p className="text-xs text-muted-foreground">
          Press Enter or comma to add.
        </p>
      )}
    </div>
  );
}

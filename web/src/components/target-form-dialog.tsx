"use client";

import * as React from "react";
import { zodResolver } from "@hookform/resolvers/zod";
import { Controller, useForm } from "react-hook-form";
import { ChevronDown, ChevronRight, KeyRound } from "lucide-react";
import { toast } from "sonner";

import { ChipInput } from "@/components/chip-input";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ApiError } from "@/lib/api/client";
import { useCreateTarget, useUpdateTarget } from "@/lib/api/hooks";
import type { TargetCreateValues } from "@/lib/api/targets";
import type { Target } from "@/lib/api/types";
import {
  DEFAULT_TARGET_FORM_VALUES,
  SCANNER_MODULES,
  TargetFormSchema,
  type ScannerModule,
  type TargetFormValues,
} from "@/lib/validators/target";
import { cn } from "@/lib/utils";

type Mode =
  | { kind: "create" }
  | { kind: "edit"; target: Target };

interface TargetFormDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  mode: Mode;
  onSaved?: (target: Target) => void;
}

/**
 * Create + edit form for a target. Both modes share validation; the
 * only edit-mode difference is the auth-token UI: by default we DON'T
 * send the token field (preserving the existing one), and a "Replace
 * token" toggle reveals the input.
 */
export function TargetFormDialog({
  open,
  onOpenChange,
  mode,
  onSaved,
}: TargetFormDialogProps) {
  const createMutation = useCreateTarget();
  const updateMutation = useUpdateTarget();
  const isEdit = mode.kind === "edit";

  const defaults = React.useMemo<TargetFormValues>(() => {
    if (!isEdit) return DEFAULT_TARGET_FORM_VALUES;
    const t = (mode as { kind: "edit"; target: Target }).target;
    return {
      name: t.name,
      base_url: t.base_url,
      auth_header: t.auth_header,
      auth_token: "", // never round-tripped from the server
      scope: t.scope,
      excluded_paths: t.excluded_paths,
      test_user_ids: t.test_user_ids,
      rate_limit_rps: t.rate_limit_rps,
      enabled_modules:
        t.enabled_modules.length === 0
          ? [...SCANNER_MODULES]
          : (t.enabled_modules.filter((m) =>
              (SCANNER_MODULES as readonly string[]).includes(m),
            ) as ScannerModule[]),
    };
  }, [isEdit, mode]);

  const form = useForm<TargetFormValues>({
    resolver: zodResolver(TargetFormSchema),
    defaultValues: defaults,
  });

  // Reset when the dialog (re-)opens or the edited target changes.
  React.useEffect(() => {
    if (open) form.reset(defaults);
  }, [open, defaults, form]);

  const [advancedOpen, setAdvancedOpen] = React.useState(false);
  const [replaceToken, setReplaceToken] = React.useState(false);
  const [submitError, setSubmitError] = React.useState<string | null>(null);

  // ``server_error`` is a virtual field — react-hook-form's setError
  // lets us thread server-side issues into the form's error state.
  const onSubmit = form.handleSubmit(async (values) => {
    setSubmitError(null);

    // Collapse "all modules selected" → [] (API semantics: empty = all).
    const enabled_modules =
      values.enabled_modules.length === SCANNER_MODULES.length
        ? []
        : values.enabled_modules;

    const payload: TargetCreateValues = {
      name: values.name.trim(),
      base_url: values.base_url.trim(),
      auth_header: values.auth_header.trim() || "Authorization",
      scope: values.scope,
      excluded_paths: values.excluded_paths,
      test_user_ids: values.test_user_ids,
      rate_limit_rps: values.rate_limit_rps,
      enabled_modules,
    };

    const shouldSendToken =
      values.auth_token && values.auth_token.length > 0 &&
      (!isEdit || replaceToken);
    if (shouldSendToken) {
      payload.auth_token = values.auth_token;
    }

    try {
      let saved: Target;
      if (isEdit) {
        const target = (mode as { kind: "edit"; target: Target }).target;
        saved = await updateMutation.mutateAsync({ id: target.id, values: payload });
      } else {
        saved = await createMutation.mutateAsync(payload);
      }
      toast.success(isEdit ? "Target saved" : "Target added");
      onSaved?.(saved);
      onOpenChange(false);
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        // Name conflict — server is supposed to translate to 409 with a
        // specific code. Today the duplicate-name IntegrityError surfaces
        // as 500, so this branch is defensive: when the API catches that
        // case, this will Just Work.
        form.setError("name", { message: "A target with that name already exists." });
        return;
      }
      if (err instanceof ApiError && err.status === 422) {
        setSubmitError(`Couldn't save target: ${err.code}`);
        return;
      }
      setSubmitError(
        "Couldn't save target. The name may already be in use, or the server hit an unexpected error.",
      );
    }
  });

  const isPending = createMutation.isPending || updateMutation.isPending;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      {/* p-5 + gap-3 (overriding shadcn's p-6 + gap-4) keep the dialog
          under 90vh on a 1280×800 laptop with Advanced collapsed, so
          Cancel/Save stay in view without scrolling. */}
      <DialogContent className="max-w-xl max-h-[90vh] overflow-y-auto p-5 gap-3">
        <DialogHeader>
          <DialogTitle>
            {isEdit ? "Edit target" : "Add target"}
          </DialogTitle>
        </DialogHeader>

        <form className="space-y-3" onSubmit={onSubmit} noValidate>
          {/* Name */}
          <div className="space-y-1">
            <Label htmlFor="tf-name">Name *</Label>
            <Input
              id="tf-name"
              autoFocus
              autoComplete="off"
              {...form.register("name")}
            />
            <FieldHint>Internal label for this target.</FieldHint>
            <FieldError message={form.formState.errors.name?.message} />
          </div>

          {/* Base URL */}
          <div className="space-y-1">
            <Label htmlFor="tf-base-url">Base URL *</Label>
            <Input
              id="tf-base-url"
              autoComplete="off"
              placeholder="https://api.example.com"
              {...form.register("base_url")}
            />
            <FieldHint>The root URL of the API to scan.</FieldHint>
            <FieldError message={form.formState.errors.base_url?.message} />
          </div>

          {/* Auth */}
          <fieldset className="space-y-2 rounded-md border border-slate-200 p-3">
            <legend className="px-1 text-xs font-medium uppercase tracking-wide text-slate-600">
              Authentication (optional)
            </legend>
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <Label htmlFor="tf-auth-header">Header name</Label>
                <Input
                  id="tf-auth-header"
                  placeholder="Authorization"
                  {...form.register("auth_header")}
                />
              </div>
              <div className="space-y-1">
                <Label htmlFor="tf-auth-token">Token</Label>
                {isEdit && !replaceToken ? (
                  <div className="flex items-center justify-between rounded-md border border-input bg-muted/30 px-3 py-2 text-sm">
                    <span className="inline-flex items-center gap-1.5 text-muted-foreground">
                      <KeyRound className="h-3.5 w-3.5" />
                      {(mode as { kind: "edit"; target: Target }).target
                        .auth_token_set
                        ? "Token set"
                        : "No token"}
                    </span>
                    <button
                      type="button"
                      onClick={() => setReplaceToken(true)}
                      className="text-xs font-medium text-foreground hover:underline"
                    >
                      Replace token
                    </button>
                  </div>
                ) : (
                  <Input
                    id="tf-auth-token"
                    type="password"
                    autoComplete="off"
                    placeholder="your-api-token"
                    {...form.register("auth_token")}
                  />
                )}
              </div>
            </div>
            <FieldHint>
              Stored encrypted; never shown again after save.
            </FieldHint>
            <FieldError message={form.formState.errors.auth_token?.message} />
          </fieldset>

          {/* Advanced */}
          <div className="rounded-md border border-slate-200">
            <button
              type="button"
              className="flex w-full items-center justify-between px-3 py-2 text-sm"
              onClick={() => setAdvancedOpen((v) => !v)}
              aria-expanded={advancedOpen}
            >
              <span className="font-medium">Advanced</span>
              {advancedOpen ? (
                <ChevronDown className="h-4 w-4" />
              ) : (
                <ChevronRight className="h-4 w-4" />
              )}
            </button>
            {advancedOpen ? (
              <div className="space-y-4 border-t border-slate-200 p-3">
                <Controller
                  control={form.control}
                  name="scope"
                  render={({ field }) => (
                    <div className="space-y-1">
                      <Label>Scope hosts</Label>
                      <ChipInput
                        value={field.value}
                        onChange={field.onChange}
                        placeholder="api.example.com"
                      />
                    </div>
                  )}
                />
                <Controller
                  control={form.control}
                  name="excluded_paths"
                  render={({ field }) => (
                    <div className="space-y-1">
                      <Label>Excluded paths</Label>
                      <ChipInput
                        value={field.value}
                        onChange={field.onChange}
                        placeholder="/api/v1/internal"
                      />
                    </div>
                  )}
                />
                <Controller
                  control={form.control}
                  name="test_user_ids"
                  render={({ field }) => (
                    <div className="space-y-1">
                      <Label>Test user IDs</Label>
                      <ChipInput
                        value={field.value}
                        onChange={field.onChange}
                        placeholder="1001"
                      />
                    </div>
                  )}
                />
                <div className="grid gap-3 sm:grid-cols-2">
                  <div className="space-y-1">
                    <Label htmlFor="tf-rate">Rate limit (req/sec)</Label>
                    <Input
                      id="tf-rate"
                      type="number"
                      step="0.1"
                      min="0.1"
                      max="50"
                      {...form.register("rate_limit_rps", { valueAsNumber: true })}
                    />
                    <FieldError
                      message={form.formState.errors.rate_limit_rps?.message}
                    />
                  </div>
                  <Controller
                    control={form.control}
                    name="enabled_modules"
                    render={({ field }) => (
                      <div className="space-y-1.5">
                        <Label>Enabled modules</Label>
                        <div className="grid grid-cols-2 gap-1">
                          {SCANNER_MODULES.map((mod) => {
                            const checked = field.value.includes(mod);
                            return (
                              <label
                                key={mod}
                                className="flex cursor-pointer items-center gap-2 rounded px-2 py-1 text-sm hover:bg-slate-50"
                              >
                                <input
                                  type="checkbox"
                                  checked={checked}
                                  onChange={(e) =>
                                    field.onChange(
                                      e.target.checked
                                        ? [...field.value, mod]
                                        : field.value.filter((m) => m !== mod),
                                    )
                                  }
                                />
                                <span className="font-mono text-xs">{mod}</span>
                              </label>
                            );
                          })}
                        </div>
                        <FieldHint>
                          Selecting all five is equivalent to "run every module".
                        </FieldHint>
                      </div>
                    )}
                  />
                </div>
              </div>
            ) : null}
          </div>

          {submitError ? (
            <p
              role="alert"
              className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-sm text-destructive"
            >
              {submitError}
            </p>
          ) : null}

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => onOpenChange(false)}
              disabled={isPending}
            >
              Cancel
            </Button>
            <Button type="submit" disabled={isPending}>
              {isPending
                ? "Saving…"
                : isEdit
                ? "Save changes"
                : "Add target"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function FieldHint({ children }: { children: React.ReactNode }) {
  return <p className="text-xs text-muted-foreground">{children}</p>;
}

function FieldError({ message, className }: { message?: string; className?: string }) {
  if (!message) return null;
  return (
    <p className={cn("text-xs font-medium text-destructive", className)}>
      {message}
    </p>
  );
}

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi, beforeEach } from "vitest";

vi.mock("@/lib/api/targets", () => ({
  listTargets: vi.fn(),
  createTarget: vi.fn(),
  updateTarget: vi.fn(),
  deleteTarget: vi.fn(),
  getTarget: vi.fn(),
}));

import * as targetsApi from "@/lib/api/targets";
import { TargetFormDialog } from "@/components/target-form-dialog";

function renderDialog() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <TargetFormDialog
        open
        onOpenChange={() => undefined}
        mode={{ kind: "create" }}
      />
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
});

describe("TargetFormDialog", () => {
  it("blocks submit and shows a name error when name is empty", async () => {
    const user = userEvent.setup();
    renderDialog();

    // Pre-fill the base URL so only name is invalid.
    await user.type(
      screen.getByLabelText(/base url/i),
      "https://api.example.com",
    );
    await user.click(screen.getByRole("button", { name: /add target/i }));

    expect(await screen.findByText(/name is required/i)).toBeInTheDocument();
    expect(targetsApi.createTarget).not.toHaveBeenCalled();
  });

  it("rejects a non-http base URL", async () => {
    const user = userEvent.setup();
    renderDialog();

    await user.type(screen.getByLabelText(/^name \*$/i), "demo");
    await user.type(screen.getByLabelText(/base url/i), "not-a-url");
    await user.click(screen.getByRole("button", { name: /add target/i }));

    expect(
      await screen.findByText(/must be a valid http/i),
    ).toBeInTheDocument();
    expect(targetsApi.createTarget).not.toHaveBeenCalled();
  });

  it("submits a valid payload, collapsing all-modules-selected to []", async () => {
    const user = userEvent.setup();
    vi.mocked(targetsApi.createTarget).mockResolvedValueOnce({
      id: "00000000-0000-0000-0000-000000000001",
      organization_id: "00000000-0000-0000-0000-000000000002",
      name: "demo",
      base_url: "https://api.example.com",
      scope: [],
      excluded_paths: [],
      test_user_ids: [],
      auth_header: "Authorization",
      auth_token_set: false,
      rate_limit_rps: 5,
      enabled_modules: [],
      is_active: true,
      created_at: "2026-05-24T00:00:00Z",
      updated_at: "2026-05-24T00:00:00Z",
    });
    renderDialog();

    await user.type(screen.getByLabelText(/^name \*$/i), "demo");
    await user.type(
      screen.getByLabelText(/base url/i),
      "https://api.example.com",
    );
    await user.click(screen.getByRole("button", { name: /add target/i }));

    // Wait for the mock to be called by polling — useMutation runs async.
    await vi.waitFor(() => {
      expect(targetsApi.createTarget).toHaveBeenCalledTimes(1);
    });
    const payload = vi.mocked(targetsApi.createTarget).mock.calls[0][0];
    expect(payload.name).toBe("demo");
    expect(payload.base_url).toBe("https://api.example.com");
    // All five modules selected by default → empty array means "all".
    expect(payload.enabled_modules).toEqual([]);
    // Token field was empty so the payload omits it (preserves any
    // existing server-side token on edit mode).
    expect(payload.auth_token).toBeUndefined();
  });
});

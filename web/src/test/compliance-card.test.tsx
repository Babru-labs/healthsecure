import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { ComplianceCard } from "@/components/compliance-card";

describe("ComplianceCard", () => {
  it("renders all four frameworks when each has citations", () => {
    render(
      <ComplianceCard
        compliance={{
          hipaa: ["164.312(a)(1) — Access Control"],
          gdpr: ["Art. 5(1)(f) — Integrity and confidentiality"],
          hitrust: ["01.b — User Registration"],
          dpdp: ["§8 — Security safeguards"],
        }}
      />,
    );
    expect(screen.getByText("HIPAA")).toBeInTheDocument();
    expect(screen.getByText("GDPR")).toBeInTheDocument();
    expect(screen.getByText("HITRUST")).toBeInTheDocument();
    expect(screen.getByText("India DPDP")).toBeInTheDocument();
    expect(screen.getByText("164.312(a)(1)")).toBeInTheDocument();
    expect(screen.getByText("Access Control")).toBeInTheDocument();
  });

  it("omits frameworks with empty citation arrays", () => {
    render(
      <ComplianceCard
        compliance={{
          hipaa: ["164.312(a)(1) — Access Control"],
          gdpr: [],
          hitrust: [],
          dpdp: [],
        }}
      />,
    );
    expect(screen.getByText("HIPAA")).toBeInTheDocument();
    expect(screen.queryByText("GDPR")).not.toBeInTheDocument();
    expect(screen.queryByText("HITRUST")).not.toBeInTheDocument();
    expect(screen.queryByText("India DPDP")).not.toBeInTheDocument();
  });

  it("shows the friendly empty-state copy when no framework has citations", () => {
    render(
      <ComplianceCard
        compliance={{ hipaa: [], gdpr: [], hitrust: [], dpdp: [] }}
      />,
    );
    expect(
      screen.getByText(/no compliance citations/i),
    ).toBeInTheDocument();
  });
});

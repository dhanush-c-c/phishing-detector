import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fullResult } from "./test/fixtures";

const analyzeUrl = vi.fn();
const describeError = vi.fn();
const getHealth = vi.fn();

vi.mock("./api", () => ({
  analyzeUrl: (...args) => analyzeUrl(...args),
  describeError: (...args) => describeError(...args),
  getHealth: (...args) => getHealth(...args),
}));

import App from "./App";

function submitUrl(value) {
  fireEvent.change(screen.getByLabelText(/URL to analyse/i), {
    target: { value },
  });
  fireEvent.click(screen.getByRole("button", { name: /^analyze$/i }));
}

describe("App report gating", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    getHealth.mockResolvedValue({ status: "ok", model_ready: true });
  });

  it("does not offer View report after an analysis error", async () => {
    analyzeUrl.mockRejectedValue(new Error("blocked"));
    describeError.mockReturnValue("BLOCKED_ADDRESS: reserved address");

    render(<App />);
    submitUrl("http://127.0.0.1/");

    expect(await screen.findByText("Analysis failed")).toBeInTheDocument();
    expect(
      screen.getByText("BLOCKED_ADDRESS: reserved address")
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /view report/i })
    ).not.toBeInTheDocument();
  });

  it("offers View report after success and opens the printable report", async () => {
    analyzeUrl.mockResolvedValue(fullResult);

    render(<App />);
    submitUrl("https://example.com/login");

    const viewReport = await screen.findByRole("button", {
      name: /view report/i,
    });
    fireEvent.click(viewReport);

    expect(
      screen.getByRole("heading", { name: /phishing scan report/i })
    ).toBeInTheDocument();
    expect(screen.getByTestId("defanged-url")).toHaveTextContent(
      "hxxps://example[.]com/login?next=/account"
    );

    fireEvent.click(screen.getByRole("button", { name: /^back$/i }));
    expect(
      screen.getByRole("button", { name: /view report/i })
    ).toBeInTheDocument();
  });
});

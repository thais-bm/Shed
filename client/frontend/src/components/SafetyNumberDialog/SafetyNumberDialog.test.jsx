import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import SafetyNumberDialog from "./SafetyNumberDialog.jsx";

const originalNumber = "12345 23456 34567 45678 56789 67890";
const changedNumber = "12345 23456 34567 45678 56789 67891";

function renderDialog(
  safetyNumber = originalNumber,
  { verified = false, previouslyVerified = false, onConfirm = vi.fn() } = {},
) {
  return render(
    <SafetyNumberDialog
      open
      contact="bob"
      safetyNumber={safetyNumber}
      verified={verified}
      previouslyVerified={previouslyVerified}
      onConfirm={onConfirm}
      onClose={() => {}}
    />,
  );
}

describe("SafetyNumberDialog", () => {
  it("orienta a verificação manual e solicita a confirmação à API local", () => {
    const onConfirm = vi.fn();
    const view = renderDialog(originalNumber, { onConfirm });

    expect(screen.getByRole("alert")).toHaveTextContent(/primeiro contato/i);
    expect(screen.getByRole("alert")).toHaveTextContent(/canal independente/i);
    expect(screen.getByText(/não confirma a identidade automaticamente/i)).toBeInTheDocument();

    fireEvent.click(
      screen.getByRole("button", { name: /confirmar comparação manual/i }),
    );
    expect(onConfirm).toHaveBeenCalledWith(originalNumber);

    view.rerender(
      <SafetyNumberDialog
        open
        contact="bob"
        safetyNumber={originalNumber}
        verified
        previouslyVerified
        onConfirm={onConfirm}
        onClose={() => {}}
      />,
    );
    expect(screen.getByRole("alert")).toHaveTextContent(/confirmou após compará-lo manualmente/i);
  });

  it("avisa quando um Safety Number previamente confirmado muda", () => {
    const onConfirm = vi.fn();
    const { rerender } = renderDialog(originalNumber, {
      verified: true,
      previouslyVerified: true,
      onConfirm,
    });

    rerender(
      <SafetyNumberDialog
        open
        contact="bob"
        safetyNumber={changedNumber}
        verified={false}
        previouslyVerified
        onConfirm={onConfirm}
        onClose={() => {}}
      />,
    );

    expect(screen.getByRole("alert")).toHaveClass("MuiAlert-standardError");
    expect(screen.getByRole("alert")).toHaveTextContent(/mudou desde a última verificação/i);
    expect(
      screen.getByRole("button", { name: /confirmar nova comparação/i }),
    ).toBeInTheDocument();

    fireEvent.click(
      screen.getByRole("button", { name: /confirmar nova comparação/i }),
    );

    expect(onConfirm).toHaveBeenCalledWith(changedNumber);
  });

  it("não permite confirmar Safety Numbers em formato inválido", () => {
    renderDialog("código inválido", { previouslyVerified: true });

    expect(screen.getByRole("alert")).toHaveTextContent(/formato inválido/i);
    expect(
      screen.queryByRole("button", { name: /confirmar comparação/i }),
    ).not.toBeInTheDocument();
  });
});

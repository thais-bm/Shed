import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import SafetyNumberDialog from "./SafetyNumberDialog.jsx";

const originalNumber = "12345 23456 34567 45678 56789 67890";
const changedNumber = "12345 23456 34567 45678 56789 67891";

function renderDialog(safetyNumber = originalNumber) {
  return render(
    <SafetyNumberDialog
      open
      owner="alice"
      contact="bob"
      safetyNumber={safetyNumber}
      onClose={() => {}}
    />,
  );
}

describe("SafetyNumberDialog", () => {
  it("orienta a verificação manual no primeiro contato e salva a confirmação", () => {
    renderDialog();

    expect(screen.getByRole("alert")).toHaveTextContent(/primeiro contato/i);
    expect(screen.getByRole("alert")).toHaveTextContent(/canal independente/i);
    expect(screen.getByText(/não confirma a identidade automaticamente/i)).toBeInTheDocument();

    fireEvent.click(
      screen.getByRole("button", { name: /confirmar comparação manual/i }),
    );

    expect(screen.getByRole("alert")).toHaveTextContent(/confirmou após compará-lo manualmente/i);
    expect(localStorage.getItem("shed.verified-safety-number.alice.bob")).toBe(
      originalNumber,
    );
  });

  it("avisa quando um Safety Number previamente confirmado muda", () => {
    const { rerender } = renderDialog();
    fireEvent.click(
      screen.getByRole("button", { name: /confirmar comparação manual/i }),
    );

    rerender(
      <SafetyNumberDialog
        open
        owner="alice"
        contact="bob"
        safetyNumber={changedNumber}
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

    expect(screen.getByRole("alert")).toHaveTextContent(/confirmou após compará-lo manualmente/i);
    expect(localStorage.getItem("shed.verified-safety-number.alice.bob")).toBe(
      changedNumber,
    );
  });

  it("não permite confirmar Safety Numbers em formato inválido", () => {
    renderDialog("código inválido");

    expect(screen.getByRole("alert")).toHaveTextContent(/formato inválido/i);
    expect(
      screen.queryByRole("button", { name: /confirmar comparação/i }),
    ).not.toBeInTheDocument();
    expect(
      localStorage.getItem("shed.verified-safety-number.alice.bob"),
    ).toBeNull();
  });
});

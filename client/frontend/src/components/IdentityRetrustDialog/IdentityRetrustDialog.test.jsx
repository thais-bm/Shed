import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import IdentityRetrustDialog from "./IdentityRetrustDialog.jsx";

const services = vi.hoisted(() => ({
  buscarFingerprintIdentidade: vi.fn(),
}));

vi.mock("../../services/index.js", () => services);

describe("IdentityRetrustDialog", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    services.buscarFingerprintIdentidade.mockResolvedValue(
      "A1B2 C3D4 E5F6 0718",
    );
  });

  it("requires matching an independently compared fingerprint before re-trusting", async () => {
    const onConfirm = vi.fn().mockResolvedValue(undefined);
    render(
      <IdentityRetrustDialog
        open
        contact="bob"
        onConfirm={onConfirm}
        onClose={() => {}}
      />,
    );

    expect(await screen.findByText("A1B2 C3D4 E5F6 0718")).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent(/canal independente/i);
    const confirmButton = screen.getByRole("button", {
      name: /confirmar nova identidade/i,
    });
    expect(confirmButton).toBeDisabled();

    fireEvent.change(
      screen.getByRole("textbox", {
        name: /fingerprint conferido por canal independente/i,
      }),
      { target: { value: "A1B2 C3D4 E5F6 0718" } },
    );
    expect(confirmButton).toBeEnabled();
    fireEvent.click(confirmButton);

    await waitFor(() =>
      expect(onConfirm).toHaveBeenCalledWith("A1B2 C3D4 E5F6 0718"),
    );
  });
});

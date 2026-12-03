import { fireEvent, render, screen } from "@testing-library/react";
import { AppThemeProvider } from "../theme/ThemeProvider.jsx";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import ChatPage from "./ChatPage.jsx";

const services = vi.hoisted(() => ({
  aceitarAmizade: vi.fn(),
  buscarAmigos: vi.fn(),
  buscarHistorico: vi.fn(),
  buscarSafetyNumber: vi.fn(),
  buscarFingerprintIdentidade: vi.fn(),
  buscarUsuarios: vi.fn(),
  confirmarSafetyNumber: vi.fn(),
  enviarMensagem: vi.fn(),
  iniciarChat: vi.fn(),
  recusarAmizade: vi.fn(),
  reconfiarIdentidade: vi.fn(),
  sair: vi.fn(),
  solicitarAmizade: vi.fn(),
}));

vi.mock("../services/index.js", () => services);
vi.mock("../hooks/usePolling.js", () => ({ usePolling: () => {} }));

describe("ChatPage", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    sessionStorage.setItem("shed.username", "alice");
    services.buscarAmigos.mockResolvedValue({
      friends: ["bob"],
      pendingReceived: [],
      pendingSent: [],
    });
    services.buscarHistorico.mockResolvedValue([]);
    services.iniciarChat.mockResolvedValue({});
    services.buscarSafetyNumber.mockRejectedValue(
      new Error("Sessão não estabelecida."),
    );
  });

  it("mostra erros ao buscar informações de segurança como alertas", async () => {
    render(
      <AppThemeProvider>
        <MemoryRouter initialEntries={["/chat"]}>
          <Routes>
            <Route path="/chat" element={<ChatPage />} />
          </Routes>
        </MemoryRouter>
      </AppThemeProvider>,
    );

    fireEvent.click(await screen.findByText("bob"));
    fireEvent.click(screen.getByRole("button", { name: "Ver Safety Number" }));

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveClass("MuiAlert-standardError");
    expect(alert).toHaveTextContent("Sessão não estabelecida.");
  });

  it("preserva o rascunho quando o envio abre a verificação de segurança", async () => {
    render(
      <AppThemeProvider>
        <MemoryRouter initialEntries={["/chat"]}>
          <Routes>
            <Route path="/chat" element={<ChatPage />} />
          </Routes>
        </MemoryRouter>
      </AppThemeProvider>,
    );

    fireEvent.click(await screen.findByText("bob"));
    const input = await screen.findByPlaceholderText("Escreva uma mensagem...");
    fireEvent.change(input, { target: { value: "draft message" } });
    fireEvent.submit(input.closest("form"));

    expect(
      await screen.findByText(
        "Compare e confirme o Safety Number por um canal independente antes de enviar.",
      ),
    ).toBeInTheDocument();
    expect(input).toHaveValue("draft message");
    expect(services.enviarMensagem).not.toHaveBeenCalled();
  });
});

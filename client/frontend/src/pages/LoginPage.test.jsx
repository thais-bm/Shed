import { fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import LoginPage from "./LoginPage.jsx";

const { entrar, cadastrar } = vi.hoisted(() => ({
  entrar: vi.fn(),
  cadastrar: vi.fn(),
}));

vi.mock("../services/index.js", () => ({ entrar, cadastrar }));

describe("LoginPage", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("exibe erros de autenticação sem avançar para o chat", async () => {
    entrar.mockRejectedValue(new Error("Credenciais inválidas."));
    render(
      <MemoryRouter initialEntries={["/login"]}>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/chat" element={<p>Chat autenticado</p>} />
        </Routes>
      </MemoryRouter>,
    );

    fireEvent.change(screen.getByRole("textbox", { name: /nome de usuário/i }), {
      target: { value: "alice" },
    });
    fireEvent.change(screen.getByLabelText(/senha/i), {
      target: { value: "senha-segura" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Entrar" }));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Credenciais inválidas.",
    );
    expect(screen.queryByText("Chat autenticado")).not.toBeInTheDocument();
  });
});

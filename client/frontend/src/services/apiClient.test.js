import { beforeEach, describe, expect, it, vi } from "vitest";
import { apiClient } from "./apiClient.js";
import { cadastrar, entrar, sair } from "./authService.js";

describe("apiClient e authService (Bearer token)", () => {
  beforeEach(() => {
    sessionStorage.clear();
    vi.restoreAllMocks();
  });

  it("salva o token no login, envia Authorization Bearer e remove no logout", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (url) => {
      if (String(url).endsWith("/auth/login")) {
        return new Response(
          JSON.stringify({ access_token: "jwt-alice", username: "alice" }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    });

    await entrar("Alice", "SenhaForte123!");
    expect(sessionStorage.getItem("shed.token")).toBe("jwt-alice");

    await apiClient.get("/friends");
    const friendsCallHeaders = fetchMock.mock.calls[1][1].headers;
    expect(friendsCallHeaders.get("Authorization")).toBe("Bearer jwt-alice");

    await sair();
    const logoutCallHeaders = fetchMock.mock.calls[2][1].headers;
    expect(logoutCallHeaders.get("Authorization")).toBe("Bearer jwt-alice");
    expect(sessionStorage.getItem("shed.token")).toBeNull();
  });

  it("salva o token no cadastro", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(
        JSON.stringify({ access_token: "jwt-bob", username: "bob" }),
        { status: 200, headers: { "content-type": "application/json" } },
      ),
    );

    await cadastrar("Bob", "SenhaForte123!");
    expect(sessionStorage.getItem("shed.token")).toBe("jwt-bob");
  });
});

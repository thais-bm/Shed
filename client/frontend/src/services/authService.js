import { apiClient } from "./apiClient.js";

function storeSessionToken(result) {
  if (result?.access_token) {
    sessionStorage.setItem("shed.token", result.access_token);
  }
  return result;
}

export async function entrar(username, password) {
  const result = await apiClient.post("/auth/login", {
    username: normalizeUsername(username),
    password,
  });
  return storeSessionToken(result);
}

export async function cadastrar(username, password) {
  const result = await apiClient.post("/auth/register", {
    username: normalizeUsername(username),
    password,
  });
  return storeSessionToken(result);
}

export async function sair() {
  const result = await apiClient.post("/auth/logout");
  sessionStorage.removeItem("shed.token");
  return result;
}

function normalizeUsername(username) {
  return username.trim().toLowerCase();
}

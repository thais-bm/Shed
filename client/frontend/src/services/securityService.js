import { apiClient } from "./apiClient.js";

/*
Busca o Safety Number (impressão digital de 6 blocos numéricos) de uma conversa segura.

Retorno esperado da API:
{safety_number: "12345 67890 ..."}

@param {string} contato
@returns {Promise<string>}
*/
export async function buscarSafetyNumber(contato) {
  if (typeof contato !== "string" || !contato.trim()) {
    throw new Error("Informe um contato válido.");
  }

  const resultado = await apiClient.get(
    `/chat/safety-number/${encodeURIComponent(contato)}`,
  );

  if (
    typeof resultado?.safety_number !== "string" ||
    typeof resultado?.verified !== "boolean" ||
    typeof resultado?.previously_verified !== "boolean"
  ) {
    throw new Error("A API retornou um Safety Number em formato inválido.");
  }

  return {
    value: resultado.safety_number,
    verified: resultado.verified,
    previouslyVerified: resultado.previously_verified,
  };
}

export async function confirmarSafetyNumber(contato, safetyNumber) {
  if (typeof contato !== "string" || !contato.trim()) {
    throw new Error("Informe um contato válido.");
  }
  if (typeof safetyNumber !== "string" || !safetyNumber.trim()) {
    throw new Error("Informe um Safety Number válido.");
  }

  const resultado = await apiClient.post(
    `/chat/safety-number/${encodeURIComponent(contato)}/verify`,
    { safety_number: safetyNumber },
  );
  if (resultado?.verified !== true) {
    throw new Error("A API não confirmou a verificação do Safety Number.");
  }
}

export async function buscarFingerprintIdentidade(contato) {
  if (typeof contato !== "string" || !contato.trim()) {
    throw new Error("Informe um contato válido.");
  }

  const resultado = await apiClient.get(
    `/chat/identity-fingerprint/${encodeURIComponent(contato)}`,
  );
  if (
    typeof resultado?.fingerprint !== "string" ||
    !/^[A-F0-9]{4}(?: [A-F0-9]{4}){3}$/.test(resultado.fingerprint)
  ) {
    throw new Error("A API retornou um fingerprint de identidade inválido.");
  }
  return resultado.fingerprint;
}

export async function reconfiarIdentidade(contato, fingerprint) {
  if (typeof contato !== "string" || !contato.trim()) {
    throw new Error("Informe um contato válido.");
  }
  if (typeof fingerprint !== "string" || !fingerprint.trim()) {
    throw new Error("Informe o fingerprint comparado.");
  }

  const resultado = await apiClient.post(
    `/chat/retrust/${encodeURIComponent(contato)}`,
    { fingerprint: fingerprint.trim() },
  );
  if (resultado?.fingerprint !== fingerprint.trim().toUpperCase()) {
    throw new Error("A API não confirmou o fingerprint esperado.");
  }
}

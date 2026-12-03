import { useEffect, useState } from "react";
import {
  Alert,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import { buscarFingerprintIdentidade } from "../../services/index.js";

export default function IdentityRetrustDialog({
  open,
  contact,
  onConfirm,
  onClose,
}) {
  const [fingerprint, setFingerprint] = useState("");
  const [comparison, setComparison] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!open || !contact) return undefined;
    let active = true;
    setFingerprint("");
    setComparison("");
    setError("");
    setLoading(true);

    buscarFingerprintIdentidade(contact)
      .then((value) => {
        if (active) setFingerprint(value);
      })
      .catch((cause) => {
        if (active) setError(cause.message);
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, [contact, open]);

  const submit = async (event) => {
    event.preventDefault();
    if (!fingerprint || comparison.trim().toUpperCase() !== fingerprint) return;

    setSaving(true);
    setError("");
    try {
      await onConfirm(fingerprint);
      onClose();
    } catch (cause) {
      setError(cause.message);
    } finally {
      setSaving(false);
    }
  };

  const matches =
    Boolean(fingerprint) && comparison.trim().toUpperCase() === fingerprint;

  return (
    <Dialog open={open} onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>Reconfiar na identidade de {contact}</DialogTitle>
      <form onSubmit={submit}>
        <DialogContent>
          <Stack spacing={2}>
            <Alert severity="warning">
              A chave de identidade deste contato mudou. Só prossiga depois de
              comparar o fingerprint abaixo com essa pessoa por voz,
              pessoalmente ou por outro canal independente. Se não conseguir
              confirmar, feche esta janela e não envie mensagens.
            </Alert>
            {error && <Alert severity="error">{error}</Alert>}
            {loading ? (
              <Typography role="status">Consultando a chave atual…</Typography>
            ) : fingerprint ? (
              <>
                <Typography
                  component="code"
                  aria-label="Fingerprint atual"
                  sx={{ textAlign: "center", fontSize: "1.1rem" }}
                >
                  {fingerprint}
                </Typography>
                <TextField
                  label="Fingerprint conferido por canal independente"
                  value={comparison}
                  onChange={(event) => setComparison(event.target.value)}
                  autoComplete="off"
                  fullWidth
                />
              </>
            ) : null}
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button onClick={onClose} disabled={saving}>
            Cancelar
          </Button>
          <Button
            type="submit"
            variant="contained"
            disabled={loading || saving || !matches}
          >
            {saving ? "Atualizando…" : "Confirmar nova identidade"}
          </Button>
        </DialogActions>
      </form>
    </Dialog>
  );
}

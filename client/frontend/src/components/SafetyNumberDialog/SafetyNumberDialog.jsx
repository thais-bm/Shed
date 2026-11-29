import {
  Alert,
  Button,
  Dialog,
  DialogContent,
  DialogTitle,
  IconButton,
  Stack,
  Typography,
} from "@mui/material";
import { useState } from "react";
import CloseRoundedIcon from "@mui/icons-material/CloseRounded";
import SecurityRoundedIcon from "@mui/icons-material/SecurityRounded";

const verificationKey = (owner, contact) =>
  `shed.verified-safety-number.${owner.trim().toLowerCase()}.${contact.trim().toLowerCase()}`;

export default function SafetyNumberDialog({
  open,
  owner,
  contact,
  safetyNumber,
  onClose,
}) {
  const normalizedNumber = safetyNumber?.trim() ?? "";
  const blocks = normalizedNumber.split(/\s+/).filter(Boolean);
  const hasValidFormat = /^\d{5}(?:\s+\d{5}){5}$/.test(normalizedNumber);
  const key = verificationKey(owner, contact);
  const [savedVerification, setSavedVerification] = useState({
    key: "",
    value: "",
  });
  const previouslyVerified =
    savedVerification.key === key
      ? savedVerification.value
      : localStorage.getItem(key);
  const hasSafetyNumber = Boolean(normalizedNumber && hasValidFormat);
  const hasInvalidSafetyNumber = Boolean(normalizedNumber && !hasValidFormat);
  const hasChanged =
    hasSafetyNumber &&
    Boolean(previouslyVerified) &&
    previouslyVerified !== safetyNumber;
  const isVerified =
    hasSafetyNumber &&
    Boolean(previouslyVerified) &&
    previouslyVerified === safetyNumber;

  const confirmManualComparison = () => {
    localStorage.setItem(key, normalizedNumber);
    setSavedVerification({ key, value: normalizedNumber });
  };

  return (
    <Dialog open={open} onClose={onClose} maxWidth="xs" fullWidth>
      <DialogTitle sx={{ pr: 6 }}>
        Verificação de segurança
        <IconButton
          onClick={onClose}
          aria-label="Fechar verificação de segurança"
          sx={{ position: "absolute", right: 12, top: 12 }}
        >
          <CloseRoundedIcon />
        </IconButton>
      </DialogTitle>
      <DialogContent>
        <Stack alignItems="center" spacing={2} py={1}>
          <SecurityRoundedIcon color="primary" sx={{ fontSize: 48 }} />
          {hasInvalidSafetyNumber ? (
            <Alert severity="error">
              O Safety Number recebido está em formato inválido. Não confirme
              nem confie neste código.
            </Alert>
          ) : hasChanged ? (
            <Alert severity="error">
              O Safety Number de <strong>{contact}</strong> mudou desde a
              última verificação. Não compartilhe informações até comparar o
              novo número com essa pessoa por um canal independente.
            </Alert>
          ) : isVerified ? (
            <Alert severity="success">
              Este Safety Number corresponde ao que você confirmou após
              compará-lo manualmente com <strong>{contact}</strong>.
            </Alert>
          ) : hasSafetyNumber ? (
            <Alert severity="warning">
              <strong>Primeiro contato:</strong> compare este Safety Number
              com <strong>{contact}</strong> por voz, pessoalmente ou outro
              canal independente antes de compartilhar informações sensíveis.
              O Shed não confirma a identidade automaticamente.
            </Alert>
          ) : (
            <Typography role="status" color="text.secondary">
              Carregando Safety Number…
            </Typography>
          )}
          <Stack className="safety-number">
            {blocks.map((block) => (
              <Typography key={block} component="span">
                {block}
              </Typography>
            ))}
          </Stack>
          <Typography
            variant="caption"
            color="text.secondary"
            textAlign="center"
          >
            A confirmação fica salva somente neste dispositivo. Se o número
            mudar, compare-o novamente antes de confiar na identidade.
          </Typography>
          {hasSafetyNumber && !isVerified && (
            <Button
              variant="contained"
              onClick={confirmManualComparison}
            >
              {hasChanged
                ? "Confirmar nova comparação"
                : "Confirmar comparação manual"}
            </Button>
          )}
        </Stack>
      </DialogContent>
    </Dialog>
  );
}

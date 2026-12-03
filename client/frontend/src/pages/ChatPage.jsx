import { useCallback, useEffect, useState } from "react";
import { Alert, Box, Snackbar } from "@mui/material";
import { useNavigate } from "react-router-dom";
import ChatWindow from "../components/ChatWindow/ChatWindow.jsx";
import IdentityRetrustDialog from "../components/IdentityRetrustDialog/IdentityRetrustDialog.jsx";
import SafetyNumberDialog from "../components/SafetyNumberDialog/SafetyNumberDialog.jsx";
import Sidebar from "../components/Sidebar/Sidebar.jsx";
import { usePolling } from "../hooks/usePolling.js";
import {
  aceitarAmizade,
  buscarAmigos,
  buscarHistorico,
  buscarSafetyNumber,
  buscarUsuarios,
  confirmarSafetyNumber,
  enviarMensagem,
  iniciarChat,
  reconfiarIdentidade,
  recusarAmizade,
  sair,
  solicitarAmizade,
} from "../services/index.js";
import "../App.css";

const emptyFriends = { friends: [], pendingReceived: [], pendingSent: [] };

export default function ChatPage() {
  const navigate = useNavigate();
  const username = sessionStorage.getItem("shed.username");
  const [data, setData] = useState(emptyFriends);
  const [activeContact, setActiveContact] = useState("");
  const [messages, setMessages] = useState([]);
  const [searchResults, setSearchResults] = useState([]);
  const [notice, setNotice] = useState({ message: "", severity: "info" });
  const [safety, setSafety] = useState({
    open: false,
    value: "",
    contact: "",
    verified: false,
    previouslyVerified: false,
  });
  const [retrustContact, setRetrustContact] = useState("");
  const showNotice = useCallback(
    (message, severity = "info") => setNotice({ message, severity }),
    [],
  );

  const loadFriends = useCallback(async () => {
    try {
      setData(await buscarAmigos());
    } catch (error) {
      showNotice(error.message, "error");
    }
  }, [showNotice]);

  const loadMessages = useCallback(async () => {
    if (!activeContact) return;
    try {
      setMessages(await buscarHistorico(activeContact));
    } catch (error) {
      showNotice(error.message, "error");
    }
  }, [activeContact, showNotice]);

  useEffect(() => {
    if (!username) {
      navigate("/login", { replace: true });
      return;
    }
    const timer = window.setTimeout(() => { void loadFriends(); }, 0);
    return () => window.clearTimeout(timer);
  }, [loadFriends, navigate, username]);

  useEffect(() => {
    const timer = window.setTimeout(() => { void loadMessages(); }, 0);
    return () => window.clearTimeout(timer);
  }, [loadMessages]);

  usePolling(loadFriends, 15000, Boolean(username));
  usePolling(loadMessages, 3000, Boolean(activeContact));

  if (!username) return null;

  const selectContact = async (contact) => {
    setActiveContact(contact);
    setMessages([]);
    try {
      await iniciarChat(contact);
    } catch (error) {
      showNotice(error.message, "error");
    }
  };

  const send = async (text) => {
    if (!safety.verified || safety.contact !== activeContact) {
      await showSafetyNumber();
      showNotice(
        "Compare e confirme o Safety Number por um canal independente antes de enviar.",
        "warning",
      );
      return false;
    }
    try {
      await enviarMensagem(activeContact, text);
    } catch (error) {
      showNotice(error.message, "error");
      return false;
    }
    try {
      await loadMessages();
    } catch (error) {
      showNotice(error.message, "error");
    }
    return true;
  };

  const showSafetyNumber = async () => {
    const contact = activeContact;
    setSafety({
      open: true,
      value: "",
      contact,
      verified: false,
      previouslyVerified: false,
    });
    try {
      const result = await buscarSafetyNumber(contact);
      setSafety({
        open: true,
        value: result.value,
        contact,
        verified: result.verified,
        previouslyVerified: result.previouslyVerified,
      });
    } catch (error) {
      setSafety({
        open: false,
        value: "",
        contact,
        verified: false,
        previouslyVerified: false,
      });
      showNotice(error.message, "error");
    }
  };

  const confirmSafetyNumber = async (safetyNumber) => {
    try {
      await confirmarSafetyNumber(safety.contact, safetyNumber);
      setSafety((current) => ({
        ...current,
        verified: true,
        previouslyVerified: true,
      }));
      showNotice("Safety Number comparado e confirmado neste dispositivo.", "success");
    } catch (error) {
      showNotice(error.message, "error");
    }
  };

  const confirmIdentityRetrust = async (fingerprint) => {
    const contact = retrustContact;
    await reconfiarIdentidade(contact, fingerprint);
    setRetrustContact("");
    setSafety({
      open: false,
      value: "",
      contact,
      verified: false,
      previouslyVerified: false,
    });
    showNotice(
      "Nova identidade fixada. Aguarde o handshake e compare novamente o Safety Number.",
      "warning",
    );
    try {
      await iniciarChat(contact);
    } catch (error) {
      showNotice(error.message, "error");
    }
  };

  const runFriendAction = async (action, contact) => {
    try {
      await action(contact);
      await loadFriends();
      showNotice("Lista de contatos atualizada.");
    } catch (error) {
      showNotice(error.message, "error");
    }
  };

  const logout = async () => {
    try {
      const result = await sair();
      sessionStorage.removeItem("shed.username");
      navigate("/login", {
        replace: true,
        state: { logoutWarning: result?.revocation_warning },
      });
    } catch (error) {
      showNotice(error.message, "error");
    }
  };

  return (
    <Box className="app-shell">
      <Sidebar
        username={username}
        friends={data.friends}
        pendingReceived={data.pendingReceived}
        pendingSent={data.pendingSent}
        activeContact={activeContact}
        onSelect={selectContact}
        searchResults={searchResults}
        onSearch={async (query) => {
          try {
            setSearchResults(await buscarUsuarios(query));
          } catch (error) {
            showNotice(error.message, "error");
          }
        }}
        onAdd={(contact) => runFriendAction(solicitarAmizade, contact)}
        onAccept={(contact) => runFriendAction(aceitarAmizade, contact)}
        onReject={(contact) => runFriendAction(recusarAmizade, contact)}
        onLogout={logout}
      />
      <ChatWindow
        contact={activeContact}
        messages={messages}
        onSend={send}
        onSafetyNumber={showSafetyNumber}
        onRetrustIdentity={() => setRetrustContact(activeContact)}
      />
      <IdentityRetrustDialog
        open={Boolean(retrustContact)}
        contact={retrustContact}
        onConfirm={confirmIdentityRetrust}
        onClose={() => setRetrustContact("")}
      />
      <SafetyNumberDialog
        open={safety.open}
        contact={safety.contact}
        safetyNumber={safety.value}
        verified={safety.verified}
        previouslyVerified={safety.previouslyVerified}
        onConfirm={confirmSafetyNumber}
        onClose={() => setSafety({ ...safety, open: false })}
      />
      <Snackbar
        open={Boolean(notice.message)}
        autoHideDuration={5000}
        onClose={() => setNotice({ message: "", severity: "info" })}
      >
        <Alert
          severity={notice.severity}
          onClose={() => setNotice({ message: "", severity: "info" })}
        >
          {notice.message}
        </Alert>
      </Snackbar>
    </Box>
  );
}

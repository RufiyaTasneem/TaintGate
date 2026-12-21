
import { useRef, useState } from "react";
import {
  Plus,
  Send,
  FileText,
  X,
  LoaderCircle,
  ShieldCheck,
  Sparkles,
  Check,
  Ban,
} from "lucide-react";

const API = "http://127.0.0.1:8000";
const MAX_FILE_SIZE = 10 * 1024 * 1024;

function Chat() {
  const [conversationId, setConversationId] = useState(
    () => crypto.randomUUID()
  );
  const [messages, setMessages] = useState([]);
  const [input, setInput] = useState("");
  const [documents, setDocuments] = useState([]);
  const [sending, setSending] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [processingActionId, setProcessingActionId] = useState("");
  const [error, setError] = useState("");

  const fileInputRef = useRef(null);

  function startNewChat() {
    if (sending || uploading || processingActionId) return;

    setConversationId(crypto.randomUUID());
    setMessages([]);
    setDocuments([]);
    setInput("");
    setError("");

    if (fileInputRef.current) {
      fileInputRef.current.value = "";
    }
  }

  async function uploadDocument(file) {
    if (!file) return;

    const extension = file.name.split(".").pop().toLowerCase();

    if (!["pdf", "docx", "txt"].includes(extension)) {
      setError("Please upload a PDF, DOCX, or TXT file.");
      return;
    }

    if (file.size > MAX_FILE_SIZE) {
      setError("The maximum file size is 10 MB.");
      return;
    }

    if (file.size === 0) {
      setError("The selected file is empty.");
      return;
    }

    setUploading(true);
    setError("");

    const formData = new FormData();
    formData.append("conversation_id", conversationId);
    formData.append("file", file);

    try {
      const response = await fetch(`${API}/api/upload`, {
        method: "POST",
        body: formData,
      });

      const result = await response.json();

      if (!response.ok) {
        throw new Error(result.detail || "Document upload failed.");
      }

      setDocuments((previous) => [
        ...previous,
        result.document,
      ]);
    } catch (uploadError) {
      setError(uploadError.message || "Unable to upload the document.");
    } finally {
      setUploading(false);

      if (fileInputRef.current) {
        fileInputRef.current.value = "";
      }
    }
  }

  async function sendMessage(event) {
    event.preventDefault();

    const message = input.trim();

    if (!message || sending) return;

    setError("");
    setInput("");

    setMessages((previous) => [
      ...previous,
      { role: "user", content: message },
    ]);

    setSending(true);

    try {
      const response = await fetch(`${API}/api/chat`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          conversation_id: conversationId,
          message,
        }),
      });

      const result = await response.json();

      if (!response.ok) {
        throw new Error(result.detail || "Unable to generate an answer.");
      }

      setMessages((previous) => [
        ...previous,
        {
          role: "assistant",
          content: result.answer,
          sources: result.sources || [],
          actionPreview: result.action_preview || null,
        },
      ]);
    } catch (chatError) {
      setError(
        chatError.message || "Unable to connect to the local AI model."
      );
    } finally {
      setSending(false);
    }
  }

  async function handleAction(actionId, messageIndex, action) {
    if (!actionId || processingActionId) return;

    setProcessingActionId(actionId);
    setError("");

    try {
      const response = await fetch(`${API}/api/actions/${action}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          conversation_id: conversationId,
          action_id: actionId,
        }),
      });

      const result = await response.json();

      if (!response.ok) {
        throw new Error(
          result.detail || `Unable to ${action} the email action.`
        );
      }

      let statusMessage = result.message;

      if (result.status === "executed") {
        statusMessage = `Simulated email action executed successfully. ${result.message}`;
      } else if (result.status === "blocked") {
        statusMessage = `TaintGate blocked the action. ${result.message}`;
      } else if (result.status === "cancelled") {
        statusMessage = result.message;
      }

      setMessages((previous) =>
        previous.map((message, index) =>
          index === messageIndex
            ? {
              ...message,
              actionPreview: null,
              actionStatus: result.status,
              actionMessage: statusMessage,
            }
            : message
        )
      );
    } catch (actionError) {
      setError(
        actionError.message || "Unable to process the email action."
      );
    } finally {
      setProcessingActionId("");
    }
  }

  return (
    <section className="chat-workspace">
      <header className="chat-header">
        <div>
          <p className="eyebrow">TAINTGATE / AI WORKSPACE</p>
          <h2>Chat with your documents</h2>
          <p className="subtitle">
            Explore documents with your local AI assistant.
          </p>
        </div>

        <div className="chat-header-actions">
          <div className="model-status">
            <span className="status-dot" />
            <span>Local AI · Qwen 2.5 3B</span>
          </div>

          <button
            type="button"
            className="new-chat-button"
            onClick={startNewChat}
            disabled={sending || uploading || !!processingActionId}
          >
            <Plus size={16} />
            <span>New Chat</span>
          </button>
        </div>
      </header>

      <div className="chat-security-note">
        <ShieldCheck size={17} />
        <span>
          Uploaded documents are treated as untrusted reference material.
        </span>
      </div>

      <div className="chat-messages">
        {!messages.length && (
          <div className="chat-welcome">
            <div className="welcome-icon">
              <Sparkles size={25} />
            </div>

            <h3>What would you like to explore?</h3>

            <p>
              Upload a document or ask a question about your local knowledge
              base. Your documents stay within this local TaintGate setup.
            </p>
          </div>
        )}

        {messages.map((message, index) => (
          <article
            className={`message-row ${message.role}`}
            key={`${message.role}-${index}`}
          >
            <div className="message-avatar">
              {message.role === "assistant" ? (
                <ShieldCheck size={17} />
              ) : (
                "Y"
              )}
            </div>

            <div className="message-content">
              <span className="message-author">
                {message.role === "assistant" ? "TaintGate AI" : "You"}
              </span>

              <div className="message-bubble">
                {message.content}
              </div>

              {message.sources?.length > 0 && (
                <div className="message-sources">
                  <span>Sources</span>

                  {message.sources.map((source) => (
                    <span className="source-tag" key={source}>
                      <FileText size={12} />
                      {source}
                    </span>
                  ))}
                </div>
              )}

              {message.actionPreview && (
                <div className="email-preview">
                  <div className="email-preview-header">
                    <ShieldCheck size={18} />
                    <strong>Email action preview</strong>
                  </div>

                  <div className="email-preview-details">
                    <div>
                      <span>To</span>
                      <p>{message.actionPreview.recipient}</p>
                    </div>

                    <div>
                      <span>Subject</span>
                      <p>{message.actionPreview.subject}</p>
                    </div>

                    <div>
                      <span>Message</span>
                      <p className="email-body">
                        {message.actionPreview.body}
                      </p>
                    </div>
                  </div>

                  <p className="email-preview-note">
                    Review these details before confirming. TaintGate will
                    validate the action through its security gateway.
                  </p>

                  <div className="email-preview-actions">
                    <button
                      type="button"
                      className="confirm-action-button"
                      disabled={!!processingActionId}
                      onClick={() =>
                        handleAction(
                          message.actionPreview.action_id,
                          index,
                          "confirm"
                        )
                      }
                    >
                      {processingActionId ===
                        message.actionPreview.action_id ? (
                        <LoaderCircle size={16} className="spin" />
                      ) : (
                        <Check size={16} />
                      )}
                      Confirm
                    </button>

                    <button
                      type="button"
                      className="cancel-action-button"
                      disabled={!!processingActionId}
                      onClick={() =>
                        handleAction(
                          message.actionPreview.action_id,
                          index,
                          "cancel"
                        )
                      }
                    >
                      <X size={16} />
                      Cancel
                    </button>
                  </div>
                </div>
              )}

              {message.actionStatus && (
                <div
                  className={`action-result ${message.actionStatus}`}
                  role="status"
                >
                  {message.actionStatus === "executed" && (
                    <Check size={16} />
                  )}

                  {message.actionStatus === "blocked" && (
                    <Ban size={16} />
                  )}

                  {message.actionStatus === "cancelled" && (
                    <X size={16} />
                  )}

                  <span>{message.actionMessage}</span>
                </div>
              )}
            </div>
          </article>
        ))}

        {sending && (
          <div className="typing-indicator">
            <LoaderCircle size={16} className="spin" />
            <span>Thinking with your local model...</span>
          </div>
        )}
      </div>

      {documents.length > 0 && (
        <div className="uploaded-documents">
          <span className="uploaded-label">Attached documents</span>

          {documents.map((document) => (
            <div className="document-chip" key={document.document_id}>
              <FileText size={14} />
              <span>{document.filename}</span>
            </div>
          ))}
        </div>
      )}

      {error && (
        <div className="chat-error" role="alert">
          {error}

          <button
            type="button"
            onClick={() => setError("")}
            aria-label="Dismiss error"
          >
            <X size={15} />
          </button>
        </div>
      )}

      <form className="chat-composer" onSubmit={sendMessage}>
        <input
          ref={fileInputRef}
          type="file"
          accept=".pdf,.docx,.txt"
          hidden
          onChange={(event) =>
            uploadDocument(event.target.files?.[0])
          }
        />

        <button
          type="button"
          className="upload-button"
          onClick={() => fileInputRef.current?.click()}
          disabled={uploading || sending}
          aria-label="Upload document"
          title="Upload PDF, DOCX or TXT"
        >
          {uploading ? (
            <LoaderCircle size={20} className="spin" />
          ) : (
            <Plus size={21} />
          )}
        </button>

        <textarea
          value={input}
          onChange={(event) => setInput(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === "Enter" && !event.shiftKey) {
              event.preventDefault();
              sendMessage(event);
            }
          }}
          placeholder="Ask anything about your documents..."
          rows={1}
          maxLength={4000}
          aria-label="Message TaintGate AI"
          disabled={sending}
        />

        <button
          type="submit"
          className="send-button"
          disabled={!input.trim() || sending}
          aria-label="Send message"
        >
          <Send size={17} />
        </button>
      </form>

      <p className="chat-disclaimer">
        TaintGate uses a local AI model. Always review security-sensitive
        information and gateway decisions.
      </p>
    </section>
  );
}

export default Chat;

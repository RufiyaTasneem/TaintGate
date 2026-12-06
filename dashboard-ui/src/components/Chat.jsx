import { useRef, useState } from "react";
import {
  Plus,
  Send,
  FileText,
  X,
  LoaderCircle,
  ShieldCheck,
  Sparkles,
} from "lucide-react";

const API = "http://127.0.0.1:8000";
const MAX_FILE_SIZE = 10 * 1024 * 1024;

function Chat() {
  const [conversationId] = useState(() => crypto.randomUUID());
  const [messages, setMessages] = useState([]);
  const [input, setInput] = useState("");
  const [documents, setDocuments] = useState([]);
  const [sending, setSending] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState("");

  const fileInputRef = useRef(null);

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

        <div className="model-status">
          <span className="status-dot" />
          <span>Local AI · Qwen 2.5 3B</span>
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
          onChange={(event) => uploadDocument(event.target.files?.[0])}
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

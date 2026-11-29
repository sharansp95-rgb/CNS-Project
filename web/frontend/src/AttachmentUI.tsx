import React, { useRef, useState } from "react";
import { useDialog } from "./useDialog";
import type { Session, Progress, OpenedAttachment } from "./session";
import { parseDescriptor, type Descriptor } from "./attachments/descriptor";

const mb = (n: number) =>
  n >= 1048576 ? (n / 1048576).toFixed(1) + " MB" : Math.ceil(n / 1024) + " KB";
export const stageText = (p: Progress) =>
  `${p.stage}… ${Math.round(p.fraction * 100)}%`;

export function Lightbox({
  item,
  close,
}: {
  item: OpenedAttachment;
  close: () => void;
}) {
  const panel = useRef<HTMLElement>(null);
  useDialog(panel, close);
  return (
    <div className="modal-backdrop lightbox" onClick={close}>
      <section
        ref={panel}
        role="dialog"
        aria-modal="true"
        aria-label="Image viewer"
        onClick={(e) => e.stopPropagation()}
      >
        <button
          className="close"
          onClick={close}
          aria-label="Close image viewer"
        >
          ×
        </button>
        <img src={item.url} alt={item.name} />
        <p className="muted small">
          {item.name} · {mb(item.size)}
        </p>
      </section>
    </div>
  );
}

export function AttachmentCard({
  session,
  descriptor: d,
  mine,
  onReceipt,
  onZoom,
}: {
  session: Session;
  descriptor: Descriptor;
  mine: boolean;
  onReceipt: (trigger: HTMLButtonElement) => void;
  onZoom: (a: OpenedAttachment) => void;
}) {
  const [progress, setProgress] = useState<Progress>();
  const [error, setError] = useState("");
  const [videoError, setVideoError] = useState(false);
  const abort = useRef<AbortController>(undefined);
  const opened = session.getOpenedAttachment(d);
  async function open() {
    setError("");
    abort.current = new AbortController();
    try {
      const a = await session.openAttachment(
        d,
        setProgress,
        abort.current.signal,
      );
      setProgress(undefined);
      if (d.kind === "image") onZoom(a);
    } catch (e) {
      setProgress(undefined);
      if ((e as Error).name !== "AbortError") setError((e as Error).message);
    }
  }
  function save(a: OpenedAttachment) {
    // Downloads from a same-origin lab frame use the enclosing page. WebKit
    // otherwise checks the blob URL against the parent's frame-src policy.
    const page =
      d.kind === "document"
        ? (window.frameElement?.ownerDocument ?? document)
        : document;
    const link = page.createElement("a");
    link.href = a.url;
    link.download = a.name; // sanitized, extension from the verified content type
    page.body.append(link);
    link.click();
    link.remove();
  }
  const thumb = d.thumb ? "data:image/jpeg;base64," + d.thumb : undefined;
  return (
    <div
      className={"bubble attachment " + (mine ? "sent" : "received")}
      data-testid="attachment"
    >
      {d.kind === "document" ? null : opened && d.kind === "video" ? (
        <video
          src={opened.url}
          controls
          playsInline
          preload="metadata"
          aria-label={"Video " + d.name}
          hidden={videoError}
          onError={() => setVideoError(true)}
        />
      ) : opened ? (
        <button
          className="att-thumb att-image-open"
          onClick={(event) => {
            event.currentTarget.focus({ preventScroll: true });
            onZoom(opened);
          }}
          aria-label={"Open image " + d.name}
        >
          <img className="att-full" src={opened.url} alt={d.name} />
        </button>
      ) : thumb ? (
        <button
          className="att-thumb"
          onClick={(event) => {
            event.currentTarget.focus({ preventScroll: true });
            void open();
          }}
          aria-label={`Open ${d.kind} ${d.name}`}
        >
          <img src={thumb} alt="" />
          <span className="att-badge">
            {d.kind === "video" ? "▶ Play" : "Open"}
          </span>
        </button>
      ) : (
        <button
          className="att-thumb att-nothumb"
          onClick={(event) => {
            event.currentTarget.focus({ preventScroll: true });
            void open();
          }}
          aria-label={`Open ${d.kind} ${d.name}`}
        >
          {d.kind === "video" ? "▶" : "🖼"}
        </button>
      )}
      <div className="att-meta">
        <strong>{d.name}</strong>
        <span>
          {mb(d.size)} · {d.kind}
        </span>
      </div>
      {d.mime === "text/csv" && (
        <p className="small">Formulas in this CSV may run in a spreadsheet.</p>
      )}
      {opened && d.kind === "video" && videoError && (
        <p className="small" role="status">
          This browser cannot play this video. Use Save to download the verified
          original and open it in a compatible player.
        </p>
      )}
      {progress && (
        <div className="att-progress">
          <div
            role="progressbar"
            aria-label="Opening encrypted attachment"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={Math.round(progress.fraction * 100)}
          >
            <span style={{ width: `${progress.fraction * 100}%` }} />
          </div>
          <small>{stageText(progress)}</small>
          <button onClick={() => abort.current?.abort()}>Cancel</button>
        </div>
      )}
      {error && (
        <p role="alert" className="att-error">
          ⚠ {error}
        </p>
      )}
      <div className="att-actions">
        {d.kind === "document" && !opened && (
          <button
            className="att-thumb"
            onClick={() => void open()}
            disabled={!!progress}
            aria-label={`Verify document ${d.name}`}
          >
            Verify document
          </button>
        )}
        {opened && <button onClick={() => save(opened)}>Save</button>}
        <button
          onClick={(event) => onReceipt(event.currentTarget)}
          aria-label={"Security receipt: attachment " + d.name}
        >
          Receipt ✓✓
        </button>
      </div>
    </div>
  );
}

export const asDescriptor = (message: string) => parseDescriptor(message);

import { useState } from "react";
import type { Answer, Prompt } from "../lib/api";
import { t } from "../lib/strings";
import { Dialog } from "./Dialog";

interface Props {
  prompt: Prompt;
  username: string;
  onSubmit: (a: Answer) => void;
  onCancel: () => void;
}

export function LoginDialog({ prompt, username, onSubmit, onCancel }: Props) {
  const [a, setA] = useState<Answer>({ username, password: "", code: "" });
  const [sent, setSent] = useState(false);
  const { kind, retry } = prompt;
  const challenge = kind.type === "key_passphrase" ? null : kind.challenge;
  const title = { login: t.loginTitle, code: t.codeTitle, key_passphrase: t.keyTitle }[kind.type];
  const ready =
    (kind.type !== "login" || (a.username !== "" && a.password !== "")) &&
    (kind.type !== "key_passphrase" || a.password !== "") &&
    (!challenge || a.code !== "");

  const input = (label: string, key: keyof Answer, secret: boolean, focus: boolean) => (
    <label className="mb-3 block">
      <span className="mb-1 block text-(--muted)">{label}</span>
      <input
        className="field"
        type={secret ? "password" : "text"}
        value={a[key]}
        autoFocus={focus}
        autoComplete="off"
        autoCapitalize="off"
        autoCorrect="off"
        spellCheck={false}
        maxLength={256}
        onChange={(e) => setA({ ...a, [key]: e.target.value })}
      />
    </label>
  );

  return (
    <Dialog title={title} onClose={onCancel}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (!ready || sent) return;
          setSent(true);
          onSubmit(a);
        }}
      >
        {retry && (
          <p role="alert" className="mb-3 rounded-lg bg-(--bad-soft) px-3 py-2 text-(--bad)">
            {kind.type === "key_passphrase" ? t.keyRetry : t.loginRetry}
          </p>
        )}
        {kind.type === "login" && input(t.username, "username", false, username === "")}
        {kind.type === "login" && input(t.password, "password", true, username !== "")}
        {kind.type === "key_passphrase" && input(t.passphrase, "password", true, true)}
        {challenge && input(challenge.text, "code", !challenge.echo, kind.type === "code")}
        <div className="mt-4 flex justify-end gap-2">
          <button type="button" className="btn" onClick={onCancel}>{t.cancel}</button>
          <button type="submit" className="btn btn-primary" disabled={!ready || sent}>{t.signIn}</button>
        </div>
      </form>
    </Dialog>
  );
}

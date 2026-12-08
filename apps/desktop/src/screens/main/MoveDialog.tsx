import { LockKeyhole } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";

import { Button, Combobox, Dialog, ErrorText, Input, Label } from "../../components/ui";
import { api, errorMessage, type Vault } from "../../lib/api";
import { useApp } from "../../lib/store";
import { toast } from "../../lib/toast";

/** Vaults items can be moved to (writable, other than `except`). */
function useTargets(except: string | undefined) {
  const vaults = useApp((s) => s.vaults);
  return vaults
    .filter((v) => v.canWrite && !v.orphaned && v.id !== except)
    .map((v) => ({ value: v.id, label: v.name, icon: <LockKeyhole className="size-4" /> }));
}

/** Moves items to another vault. */
export function MoveItemsDialog({
  open,
  onOpenChange,
  itemIds,
  fromVaultId,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  itemIds: string[];
  fromVaultId?: string;
}) {
  const { t } = useTranslation();
  const vaults = useApp((s) => s.vaults);
  const targets = useTargets(fromVaultId);
  const [target, setTarget] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setTarget(null);
      setError(null);
    }
  }, [open]);

  const move = async () => {
    if (!target) return;
    setBusy(true);
    setError(null);
    try {
      const count = await api.moveItems(itemIds, target);
      toast.success(t("move.movedItems", { count, vault: vaults.find((v) => v.id === target)?.name ?? "" }));
      await useApp.getState().loadData();
      onOpenChange(false);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange} title={t("move.itemsTitle", { count: itemIds.length })} description={t("move.itemsBody")}>
      <div className="space-y-4">
        <div>
          <Label>{t("move.to")}</Label>
          <Combobox
            value={target}
            onChange={setTarget}
            options={targets}
            placeholder={t("move.pickVault")}
            searchPlaceholder={t("common.searchPlaceholder")}
          />
          {targets.length === 0 && <p className="mt-1.5 text-xs text-muted">{t("move.noTargets")}</p>}
        </div>
        <ErrorText>{error}</ErrorText>
        <div className="flex justify-end gap-2">
          <Button onClick={() => onOpenChange(false)}>{t("common.cancel")}</Button>
          <Button variant="primary" onClick={move} loading={busy} disabled={!target}>
            {t("move.move")}
          </Button>
        </div>
      </div>
    </Dialog>
  );
}

/** Moves every item of a vault to another one, optionally deleting it. */
export function MoveVaultDialog({ vault, onOpenChange }: { vault: Vault | null; onOpenChange: (open: boolean) => void }) {
  const { t } = useTranslation();
  const vaults = useApp((s) => s.vaults);
  const targets = useTargets(vault?.id);
  const [target, setTarget] = useState<string | null>(null);
  const [deleteSource, setDeleteSource] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const isOwner = vault?.role === "owner";
  const ownedVaults = vaults.filter((v) => v.role === "owner").length;

  useEffect(() => {
    setTarget(null);
    setDeleteSource(false);
    setError(null);
  }, [vault?.id]);

  const move = async () => {
    if (!vault || !target) return;
    setBusy(true);
    setError(null);
    try {
      const count = await api.moveVaultItems(vault.id, target, deleteSource);
      toast.success(t("move.movedItems", { count, vault: vaults.find((v) => v.id === target)?.name ?? "" }));
      const store = useApp.getState();
      if (deleteSource) store.setView({ kind: "vault", id: target });
      await store.loadData();
      onOpenChange(false);
    } catch (err) {
      setError(errorMessage(err));
      await useApp.getState().loadData();
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={!!vault}
      onOpenChange={onOpenChange}
      title={t("move.vaultTitle", { name: vault?.name ?? "" })}
      description={t("move.vaultBody", { count: vault?.itemCount ?? 0 })}
    >
      <div className="space-y-4">
        <div>
          <Label>{t("move.to")}</Label>
          <Combobox
            value={target}
            onChange={setTarget}
            options={targets}
            placeholder={t("move.pickVault")}
            searchPlaceholder={t("common.searchPlaceholder")}
          />
        </div>
        {isOwner && ownedVaults > 1 && (
          <label className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-line bg-panel-2 p-3 text-[13px] leading-relaxed">
            <input
              type="checkbox"
              checked={deleteSource}
              onChange={(e) => setDeleteSource(e.target.checked)}
              className="mt-0.5 size-4 accent-[var(--accent)]"
            />
            <span>
              {t("move.deleteSource", { name: vault?.name ?? "" })}
              <span className="block text-xs text-muted">{t("move.deleteSourceHint")}</span>
            </span>
          </label>
        )}
        <ErrorText>{error}</ErrorText>
        <div className="flex justify-end gap-2">
          <Button onClick={() => onOpenChange(false)}>{t("common.cancel")}</Button>
          <Button variant="primary" onClick={move} loading={busy} disabled={!target}>
            {t("move.move")}
          </Button>
        </div>
      </div>
    </Dialog>
  );
}

/** Turns a tag into a vault: a new vault named after it (or the vault that
 * already has that name), its items moved there and, if chosen, the tag
 * taken off them. For tags that stood for vaults, as an import from a file
 * without vaults (a CSV) leaves them. */
export function TagVaultDialog({ tag, onOpenChange }: { tag: string | null; onOpenChange: (open: boolean) => void }) {
  const { t } = useTranslation();
  const vaults = useApp((s) => s.vaults);
  const items = useApp((s) => s.items);
  const [name, setName] = useState("");
  const [untag, setUntag] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (tag !== null) {
      setName(tag);
      setUntag(true);
      setError(null);
    }
  }, [tag]);

  // As the app picks them (see tag_to_vault): the tag or one under it, not
  // in Recently Deleted.
  const under = (itemTag: string) => tag !== null && (itemTag === tag || itemTag.startsWith(`${tag}/`));
  const tagged = items.filter((i) => i.trashedAt === null && i.tags.some(under));
  const writable = new Set(vaults.filter((v) => v.canWrite && !v.orphaned).map((v) => v.id));
  const movable = tagged.filter((i) => writable.has(i.vaultId)).length;
  const nested = tag === null ? undefined : tagged.flatMap((i) => i.tags).find((x) => x.startsWith(`${tag}/`));
  const wanted = name.trim();
  const existing = vaults.find((v) => writable.has(v.id) && v.name.trim().toLocaleLowerCase() === wanted.toLocaleLowerCase());

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (tag === null || !wanted) return;
    setBusy(true);
    setError(null);
    try {
      // Tried again after a failed move: the vault made the first time has
      // the name, and is used.
      const vaultId = existing?.id ?? (await api.createVault({ name: wanted, description: "", icon: "", color: "" }));
      const { moved } = await api.tagToVault(tag, vaultId, untag);
      toast.success(t("move.movedItems", { count: moved, vault: existing?.name ?? wanted }));
      const store = useApp.getState();
      store.setView({ kind: "vault", id: vaultId });
      await store.loadData();
      onOpenChange(false);
    } catch (err) {
      setError(errorMessage(err));
      await useApp.getState().loadData();
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={tag !== null} onOpenChange={onOpenChange} title={t("move.tagTitle", { tag: tag ?? "" })} description={t("move.tagBody", { count: movable })}>
      <form onSubmit={submit} className="space-y-4">
        <div>
          <Label htmlFor="tag-vault-name">{t("move.tagVaultName")}</Label>
          <Input id="tag-vault-name" autoFocus value={name} onChange={(e) => setName(e.target.value)} maxLength={100} />
          {existing && <p className="mt-1.5 text-xs text-muted">{t("move.tagExisting")}</p>}
        </div>
        <label className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-line bg-panel-2 p-3 text-[13px] leading-relaxed">
          <input type="checkbox" checked={untag} onChange={(e) => setUntag(e.target.checked)} className="mt-0.5 size-4 accent-[var(--accent)]" />
          <span>
            {t("move.untag", { tag: tag ?? "" })}
            <span className="block text-xs text-muted">{nested ? t("move.untagNestedHint", { example: nested }) : t("move.untagHint")}</span>
          </span>
        </label>
        {tagged.length > movable && <p className="text-xs text-muted">{t("move.tagReadOnly", { count: tagged.length - movable })}</p>}
        <ErrorText>{error}</ErrorText>
        <div className="flex justify-end gap-2">
          <Button type="button" onClick={() => onOpenChange(false)}>
            {t("common.cancel")}
          </Button>
          <Button type="submit" variant="primary" loading={busy} disabled={!wanted || movable === 0}>
            {existing ? t("move.move") : t("move.tagCreate")}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

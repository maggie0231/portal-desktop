import { useEffect, useState } from 'react';
import type { KitAccess, LocalKit, ToolLibraryAPI } from '../../../shared/host/tools';
import { t } from '../locales/common';
import styles from './app-access.module.scss';

export function AppAccessSwitch({
  label,
  checked,
  disabled,
  onChange,
}: {
  label: string;
  checked: boolean;
  disabled: boolean;
  onChange: (enabled: boolean) => void;
}) {
  return (
    <label className={styles.access}>
      <span>
        <strong>
          <bdi>{label}</bdi>
        </strong>
        <small>{t('appAccessHint')}</small>
      </span>
      <input
        type="checkbox"
        role="switch"
        aria-label={label}
        checked={checked}
        disabled={disabled}
        onChange={(event) => onChange(event.target.checked)}
      />
    </label>
  );
}

export function LocalKitAccess({
  kit,
  access,
}: {
  kit: LocalKit;
  access: NonNullable<ToolLibraryAPI['kitAccess']>;
}) {
  const [choice, setChoice] = useState<KitAccess>();
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const [retry, setRetry] = useState(0);
  useEffect(() => {
    let current = true;
    void access(kit.directory).then(
      (result) => {
        if (current) setChoice(result);
      },
      () => {
        if (current) setFailed(true);
      },
    );
    return () => {
      current = false;
    };
  }, [access, kit.directory, retry]);

  if (failed)
    return (
      <p className="form-error" role="alert">
        {t('appAccessFailed')}
        <button
          type="button"
          onClick={() => {
            setFailed(false);
            setRetry(retry + 1);
          }}
        >
          {t('retry')}
        </button>
      </p>
    );
  if (!choice) return <p className="field-help">{t('loading')}</p>;
  return (
    <AppAccessSwitch
      label={t('allowLocalApp')}
      checked={choice.enabled}
      disabled={busy}
      onChange={async (enabled) => {
        setBusy(true);
        try {
          setChoice(await access(kit.directory, { ...choice, enabled }));
        } catch {
          setChoice(undefined);
          setFailed(true);
        } finally {
          setBusy(false);
        }
      }}
    />
  );
}

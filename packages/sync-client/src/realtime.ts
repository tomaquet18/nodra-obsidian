// §13.5 "Realtime es una optimización": a nudge that a vault's log grew, so the idle leader ticks now
// instead of at the next poll. The nudge carries no content and no event: the leader reads what changed
// with `listEvents` exactly as after a poll, so correctness still rests on `latest_sequence` + `listEvents`
// and the poll stays as the fallback. When the socket is down, sync is what it was without it.
//
// The server side is migration 20261220000000_realtime_vault_nudge.sql: every rise of
// `vaults.latest_sequence` broadcasts `changed` on the private channel `vault:<vault_id>`, and only the
// account that owns the vault may join it. The transport is Supabase Realtime (`@supabase/realtime-js`,
// the Realtime client alone, as auth-js is the auth client alone), authorized by the login's access token.

import { REALTIME_SUBSCRIBE_STATES, RealtimeClient } from "@supabase/realtime-js";

/**
 * Listens for nudges of one vault and calls `onNudge` for each, and once more every time the channel is
 * (re)joined, since nudges sent while it was down are lost. Returns the function that stops listening.
 */
export type VaultNudges = (vaultId: string, onNudge: () => void) => () => void;

export const NUDGE_EVENT = "changed";
export const nudgeTopic = (vaultId: string) => `vault:${vaultId}`;

/** What this module uses of a Realtime client: the seam tests replace. */
export interface NudgeTransport {
  subscribe(topic: string, onEvent: () => void, onJoined: () => void): () => void;
}

export interface SupabaseNudgesOptions {
  /** The Supabase project's origin, https://<ref>.supabase.co. */
  readonly supabaseUrl: string;
  /** The project's publishable (anon) key: Realtime asks for it as `apikey`. */
  readonly anonKey: string;
  /** The login's access token, or a getter of the current one (the channel's RLS reads `auth.uid()`). */
  readonly accessToken: string | (() => string | Promise<string>);
  /** Each problem of the socket, for the host's log; never a token. */
  readonly log?: (message: string) => void;
}

export function realtimeTransport(o: SupabaseNudgesOptions): NudgeTransport {
  return {
    subscribe(topic, onEvent, onJoined) {
      const endpoint = `${o.supabaseUrl.replace(/\/+$/, "").replace(/^http/, "ws")}/realtime/v1`;
      const client = new RealtimeClient(endpoint, {
        params: { apikey: o.anonKey },
        accessToken: async () => (typeof o.accessToken === "string" ? o.accessToken : await o.accessToken()),
      });
      const channel = client.channel(topic, { config: { private: true } });
      channel.on("broadcast", { event: NUDGE_EVENT }, () => onEvent());
      channel.subscribe((status, error) => {
        if (status === REALTIME_SUBSCRIBE_STATES.SUBSCRIBED) onJoined();
        else if (status !== REALTIME_SUBSCRIBE_STATES.CLOSED) o.log?.(`realtime ${status.toLowerCase()}${error ? `: ${error.message}` : ""}`);
      });
      return () => {
        void client.removeChannel(channel).finally(() => void client.disconnect());
      };
    },
  };
}

/** The nudges of a vault over a transport (Supabase Realtime by default). */
export function vaultNudges(transport: NudgeTransport): VaultNudges {
  return (vaultId, onNudge) => {
    let open = true;
    const nudge = () => {
      if (open) onNudge();
    };
    const stop = transport.subscribe(nudgeTopic(vaultId), nudge, nudge);
    return () => {
      if (!open) return;
      open = false;
      stop();
    };
  };
}

export const supabaseNudges = (o: SupabaseNudgesOptions): VaultNudges => vaultNudges(realtimeTransport(o));

/**
 * Web (§20.2): listen only while the page is visible, as `Realtime opcional en primer plano` says, so a
 * forgotten background tab holds no socket. Becoming visible again joins again, and the join nudges.
 */
export function whileVisible(nudges: VaultNudges, page: { readonly visible: () => boolean; readonly onChange: (listener: () => void) => () => void }): VaultNudges {
  return (vaultId, onNudge) => {
    let stop: (() => void) | null = null;
    const sync = () => {
      if (page.visible() && stop === null) stop = nudges(vaultId, onNudge);
      else if (!page.visible() && stop !== null) {
        stop();
        stop = null;
      }
    };
    const off = page.onChange(sync);
    sync();
    return () => {
      off();
      stop?.();
      stop = null;
    };
  };
}

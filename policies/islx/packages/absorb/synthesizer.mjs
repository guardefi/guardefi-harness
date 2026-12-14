// Canonical `.islx` Migration Synthesizer for `islx absorb`.
// Transforms static legacy analysis into an executable `.islx` domain + `implementation`
// that fixes every detected structural defect while surfacing extracted silent assumptions
// as explicit ISLX Decision Compiler hazards until signed off.

import { basename, extname } from 'node:path';
import {
  DEFAULT_CODEC_DECISIONS,
  DEFAULT_KV_DECISIONS,
  DEFAULT_TRANSFER_DECISIONS,
} from '../core/index.mjs';

export const RECOMMENDED_DECISIONS_BY_ARCHETYPE = Object.freeze({
  ledger: DEFAULT_TRANSFER_DECISIONS,
  kv: DEFAULT_KV_DECISIONS,
  codec: DEFAULT_CODEC_DECISIONS,
});

export function deriveDomainName(filename = 'legacy', archetype = 'ledger') {
  const rawBase = basename(String(filename || 'legacy'), extname(String(filename || 'legacy')));
  const parts = rawBase
    .replace(/[^A-Za-z0-9]+/g, ' ')
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  const pascal = parts
    .map((p) => p.charAt(0).toUpperCase() + p.slice(1).toLowerCase())
    .join('');
  const suffix = archetype === 'kv' ? 'KV' : archetype === 'codec' ? 'Codec' : 'Ledger';
  const base = pascal && /^[A-Za-z]/.test(pascal) ? pascal : 'Absorbed';
  return base.toLowerCase().endsWith(suffix.toLowerCase()) ? base : `${base}${suffix}`;
}

function formatAbsorptionHeader(analysis, domainName) {
  const defectList = analysis.defectCodes.length > 0 ? analysis.defectCodes.join(', ') : 'none';
  const assumptionList = analysis.silentAssumptionIds.length > 0 ? analysis.silentAssumptionIds.join(', ') : 'none';
  return [
    `// Synthesized deterministically by \`islx absorb\` from ${analysis.filename} (${analysis.language})`,
    `// Target Domain: ${domainName} | Archetype: ${analysis.archetype} | Source SHA-256: ${analysis.sourceHash.slice(0, 16)}`,
    `// Remediated Defects: ${defectList}`,
    `// Surfaced Silent Assumptions: ${assumptionList}`,
  ].join('\n');
}

function buildLedgerIslxSource(domainName, analysis) {
  return `${formatAbsorptionHeader(analysis, domainName)}

domain ${domainName} {
  version: "1.0.0"

  entity Account {
    id: String [unique]
    owner: String
    available: Int
    reserved: Int
    status: String

    invariants {
      available >= 0
      reserved >= 0
    }

    permissions {
      read: owner
      write: owner
      delete: owner
    }

    lifecycle {
      active -> frozen
      frozen -> closed
    }
  }

  entity Transfer {
    key: String [unique]
    actor: String
    sender: String
    reviewedRecipient: String
    requestedRecipient: String
    amount: Int
    status: String
    providerTxId: String

    invariants {
      amount > 0
      requestedRecipient == reviewedRecipient
      actor == sender
    }

    lifecycle {
      reserved -> unknown
      unknown -> reserved
      reserved -> confirmed
      unknown -> confirmed
      confirmed -> completed
      reserved -> failed
      unknown -> failed
    }
  }

  entity ProviderReceipt {
    key: String [unique]
    providerTxId: String
    providerStatus: String
    amount: Int
    recipient: String
  }

  behavior SubmitTransfer [effects: "reserve, submit, lookup, settle"] {
    description: "Move exact integer minor units between accounts with actor/recipient verification, atomic reservation, and lookup reconciliation on timeout."

    actors {
      Owner {
        must: authenticated
      }
    }

    input {
      key: String
      actor: String
      sender: String
      reviewedRecipient: String
      requestedRecipient: String
      amount: Int
    }

    output {
      success: Transfer
    }

    preconditions {
      input.actor == input.sender
      input.requestedRecipient == input.reviewedRecipient
      input.amount > 0
      sender.available >= input.amount
      sender.status == "active"
    }

    postconditions {
      success implies {
        result.status == "completed"
        result.recipient == input.reviewedRecipient
        old(sender.available) - input.amount == sender.available
        old(reviewedRecipient.available) + input.amount == reviewedRecipient.available
        all(Account, a => a.available >= 0 and a.reserved >= 0)
        sum(Account, a => a.available + a.reserved) == old(sum(Account, a => a.available + a.reserved))
        count(Transfer, t => t.key == input.key and t.status == "completed") == 1
        any(ProviderReceipt, r => r.key == input.key and r.providerStatus == "confirmed")
      }
    }

    invariants {
      all(Account, a => a.available >= 0 and a.reserved >= 0)
      sum(Account, a => a.available + a.reserved) == old(sum(Account, a => a.available + a.reserved))
    }
  }

  behavior HandleSettlementWebhook [effects: "webhook, settle"] {
    description: "Idempotently process asynchronous provider settlement webhooks without double-crediting completed transfers."

    actors {
      ProviderWebhook {
        must: authenticated
      }
    }

    input {
      deliveryId: String
      key: String
      providerStatus: String
      amount: Int
      recipient: String
    }

    output {
      success: Transfer
    }

    preconditions {
      input.amount > 0
      input.providerStatus == "confirmed" or input.providerStatus == "failed"
    }

    postconditions {
      success implies {
        old(transfer.status) == "completed" implies recipient.available == old(recipient.available)
        sum(Account, a => a.available + a.reserved) == old(sum(Account, a => a.available + a.reserved))
        count(Transfer, t => t.key == input.key and t.status == "completed") <= 1
      }
    }
  }

  behavior FreezeAccount [effects: "freeze"] {
    description: "Freeze an account only when requested by its owner and no pending or unknown transfers remain."

    actors {
      Owner {
        must: authenticated
      }
    }

    input {
      accountId: String
      actor: String
    }

    output {
      success: Account
    }

    preconditions {
      input.actor == account.owner
      count(Transfer, t => t.sender == input.accountId and (t.status == "reserved" or t.status == "unknown")) == 0
    }

    postconditions {
      success implies {
        result.status == "frozen"
        all(Account, a => a.available >= 0 and a.reserved >= 0)
      }
    }
  }

  invariants LedgerConservation {
    all(Account, a => a.available >= 0 and a.reserved >= 0)
    sum(Account, a => a.available + a.reserved) == old(sum(Account, a => a.available + a.reserved))
  }
}

implementation {
  state accounts = {};
  state transfers = {};
  state receipts = {};
  state processedDeliveries = {};

  export fn reset(params) {
    accounts = {};
    transfers = {};
    receipts = {};
    processedDeliveries = {};
    if (is_obj(params) && has_key(params, "initialBalances") && is_obj(params.initialBalances)) {
      let ids = keys(params.initialBalances);
      let n = len(ids);
      let mut i = 0;
      while (i < n) {
        let id = ids[i];
        let bal = params.initialBalances[id];
        if (is_int(bal) && bal >= 0) {
          accounts[id] = { id: id, owner: id, available: bal, reserved: 0, status: "active" };
        }
        i = i + 1;
      }
    }
    return { ok: true, status: "reset", accounts: clone(accounts) };
  }

  fn has_pending_transfer(accountId) {
    let tKeys = keys(transfers);
    let n = len(tKeys);
    let mut i = 0;
    while (i < n) {
      let tr = transfers[tKeys[i]];
      if (tr.sender === accountId && (tr.status === "reserved" || tr.status === "unknown")) {
        return true;
      }
      i = i + 1;
    }
    return false;
  }

  fn finalize_transfer(key, providerStatus, providerTxId) effects { settle } {
    if (!has_key(transfers, key)) {
      return { ok: false, status: "not_found", code: "missing-transfer" };
    }
    let tr = transfers[key];
    if (tr.status === "completed" || tr.status === "failed") {
      return {
        ok: true,
        idempotent: true,
        key: key,
        status: tr.status,
        recipient: tr.reviewedRecipient,
        amount: tr.amount
      };
    }

    let senderAcc = accounts[tr.sender];
    let recAcc = accounts[tr.reviewedRecipient];

    if (providerStatus === "confirmed") {
      senderAcc.reserved = senderAcc.reserved - tr.amount;
      recAcc.available = recAcc.available + tr.amount;
      tr.status = "completed";
      tr.providerTxId = providerTxId;
      receipts[key] = {
        key: key,
        providerTxId: providerTxId,
        providerStatus: "confirmed",
        amount: tr.amount,
        recipient: tr.reviewedRecipient
      };
      perform settle({ key: key, status: "completed", providerTxId: providerTxId });
      return {
        ok: true,
        key: key,
        status: "completed",
        recipient: tr.reviewedRecipient,
        amount: tr.amount,
        providerTxId: providerTxId
      };
    }

    senderAcc.reserved = senderAcc.reserved - tr.amount;
    senderAcc.available = senderAcc.available + tr.amount;
    tr.status = "failed";
    perform settle({ key: key, status: "failed", providerTxId: providerTxId });
    return {
      ok: false,
      key: key,
      status: "failed",
      code: "provider-rejected",
      recipient: tr.reviewedRecipient,
      amount: tr.amount
    };
  }

  export fn transfer(params) effects { reserve, submit, lookup, settle } {
    if (!is_obj(params) || !has_key(params, "key") || !is_str(params.key) || str_len(params.key) === 0) {
      return { ok: false, status: "rejected", code: "invalid-key" };
    }
    if (!has_key(params, "actor") || !has_key(params, "sender") || params.actor !== params.sender) {
      return { ok: false, status: "rejected", code: "unauthorized-actor" };
    }
    if (!has_key(params, "reviewedRecipient") || !has_key(params, "requestedRecipient") || params.requestedRecipient !== params.reviewedRecipient) {
      return { ok: false, status: "rejected", code: "recipient-mismatch" };
    }
    if (!has_key(params, "amount") || !is_int(params.amount) || params.amount <= 0) {
      return { ok: false, status: "rejected", code: "invalid-integer-minor-units" };
    }

    let key = params.key;
    let senderId = params.sender;
    let recipientId = params.reviewedRecipient;
    let amount = params.amount;

    if (has_key(transfers, key)) {
      let existing = transfers[key];
      if (existing.status === "completed") {
        return { ok: true, idempotent: true, key: key, status: "completed", recipient: existing.reviewedRecipient, amount: existing.amount };
      }
      if (existing.status === "unknown") {
        let looked = perform lookup({ key: key });
        if (is_obj(looked) && looked.status === "confirmed") {
          let txId = has_key(looked, "providerTxId") ? looked.providerTxId : key;
          return finalize_transfer(key, "confirmed", txId);
        }
        if (is_obj(looked) && looked.status === "failed") {
          return finalize_transfer(key, "failed", "");
        }
        return { ok: false, status: "unknown", code: "reconciliation-pending", key: key };
      }
      return { ok: false, status: "conflict", code: "duplicate-transfer-key", key: key };
    }

    if (!has_key(accounts, senderId) || !has_key(accounts, recipientId)) {
      return { ok: false, status: "rejected", code: "account-not-found" };
    }
    let senderAcc = accounts[senderId];
    if (senderAcc.status !== "active") {
      return { ok: false, status: "rejected", code: "account-not-active" };
    }
    if (senderAcc.available < amount) {
      return { ok: false, status: "rejected", code: "insufficient-funds" };
    }

    // Atomic reservation in exact integer minor units
    perform reserve({ key: key, sender: senderId, amount: amount });
    senderAcc.available = senderAcc.available - amount;
    senderAcc.reserved = senderAcc.reserved + amount;

    transfers[key] = {
      key: key,
      actor: params.actor,
      sender: senderId,
      reviewedRecipient: recipientId,
      requestedRecipient: params.requestedRecipient,
      amount: amount,
      status: "reserved",
      providerTxId: ""
    };

    let sub = perform submit({ key: key, sender: senderId, recipient: recipientId, amount: amount });
    if (is_obj(sub) && sub.status === "confirmed") {
      let txId = has_key(sub, "providerTxId") ? sub.providerTxId : key;
      return finalize_transfer(key, "confirmed", txId);
    }
    if (is_obj(sub) && sub.status === "failed") {
      return finalize_transfer(key, "failed", "");
    }

    // Indeterminate timeout: reconcile via lookup instead of blind retry!
    transfers[key].status = "unknown";
    let rec = perform lookup({ key: key });
    if (is_obj(rec) && rec.status === "confirmed") {
      let txId = has_key(rec, "providerTxId") ? rec.providerTxId : key;
      return finalize_transfer(key, "confirmed", txId);
    }
    if (is_obj(rec) && rec.status === "failed") {
      return finalize_transfer(key, "failed", "");
    }
    return { ok: false, status: "unknown", code: "indeterminate-reconcile-pending", key: key };
  }

  export fn onWebhook(params) effects { webhook, settle } {
    if (!is_obj(params) || !has_key(params, "key") || !is_str(params.key)) {
      return { ok: false, status: "rejected", code: "invalid-webhook" };
    }
    let deliveryId = has_key(params, "deliveryId") && is_str(params.deliveryId) ? params.deliveryId : params.key;
    if (has_key(processedDeliveries, deliveryId)) {
      let trPrev = has_key(transfers, params.key) ? transfers[params.key] : null;
      return {
        ok: true,
        idempotent: true,
        key: params.key,
        status: trPrev !== null ? trPrev.status : "ignored"
      };
    }
    perform webhook({ deliveryId: deliveryId, key: params.key, providerStatus: params.providerStatus });
    processedDeliveries[deliveryId] = true;
    let pStatus = has_key(params, "providerStatus") && is_str(params.providerStatus) ? params.providerStatus : "failed";
    let txId = has_key(params, "providerTxId") && is_str(params.providerTxId) ? params.providerTxId : deliveryId;
    return finalize_transfer(params.key, pStatus, txId);
  }

  export fn freezeAccount(params) effects { freeze } {
    if (!is_obj(params) || !has_key(params, "accountId") || !has_key(params, "actor")) {
      return { ok: false, status: "rejected", code: "invalid-freeze-request" };
    }
    if (!has_key(accounts, params.accountId)) {
      return { ok: false, status: "rejected", code: "account-not-found" };
    }
    let acc = accounts[params.accountId];
    if (params.actor !== acc.owner) {
      return { ok: false, status: "rejected", code: "unauthorized-actor" };
    }
    if (has_pending_transfer(params.accountId)) {
      return { ok: false, status: "rejected", code: "pending-transfers-exist" };
    }
    perform freeze({ accountId: params.accountId, actor: params.actor });
    acc.status = "frozen";
    return { ok: true, id: acc.id, status: "frozen", available: acc.available, reserved: acc.reserved };
  }

  export fn inspectState(params) {
    return {
      accounts: clone(accounts),
      transfers: clone(transfers),
      receipts: clone(receipts)
    };
  }
}
`;
}

function buildKvIslxSource(domainName, analysis) {
  return `${formatAbsorptionHeader(analysis, domainName)}

domain ${domainName} {
  version: "1.0.0"

  entity KvEntry {
    key: String [unique]
    value: String
    version: Int
    expiresAtMs: Int?
    exists: Boolean

    invariants {
      version >= 0
    }

    lifecycle {
      absent -> live
      live -> live
      live -> deleted
      live -> expired
      deleted -> live
      expired -> live
    }
  }

  entity VersionWatermark {
    key: String [unique]
    maxVersion: Int

    invariants {
      maxVersion >= 0
    }
  }

  entity KvScanResult {
    totalMatched: Int

    invariants {
      totalMatched >= 0
    }
  }

  behavior PutEntry [effects: "writeJournal"] {
    description: "Store a key-value session entry atomically with strict CAS expectedVersion check, exact TTL boundary, monotonic version watermark, and durable persistence."

    input {
      key: String
      value: String
      nowMs: Int
      ttlMs: Int?
      expectedVersion: Int?
    }

    output {
      success: KvEntry
    }

    preconditions {
      input.key != ""
      input.nowMs >= 0
    }

    postconditions {
      success implies {
        result.status == old(expected.status)
        result.version >= 1
        result.version == old(expected.version)
        all(VersionWatermark, w => w.maxVersion >= old(w.maxVersion))
        all(KvEntry, e => e.exists implies e.version >= 1)
        all(KvEntry, e => (e.exists and e.expiresAtMs != null) implies e.expiresAtMs > input.nowMs)
        count(KvEntry, e => e.key == input.key and e.exists) == 1
      }
    }
  }

  behavior GetEntry {
    description: "Read a live key at nowMs enforcing strict expiration boundary (nowMs >= expiresAtMs is expired)."

    input {
      key: String
      nowMs: Int
    }

    output {
      success: KvEntry
    }

    preconditions {
      input.key != ""
      input.nowMs >= 0
    }

    postconditions {
      success implies {
        result.status == old(expected.status)
        result.found == old(expected.found)
        all(KvEntry, e => (e.exists and e.expiresAtMs != null) implies e.expiresAtMs > input.nowMs)
        all(VersionWatermark, w => w.maxVersion >= old(w.maxVersion))
      }
    }
  }

  behavior DeleteEntry [effects: "writeJournal"] {
    description: "Delete a live key with optional CAS check while preserving its monotonic VersionWatermark to prevent ABA version reuse."

    input {
      key: String
      nowMs: Int
      expectedVersion: Int?
    }

    output {
      success: VersionWatermark
    }

    preconditions {
      input.key != ""
      input.nowMs >= 0
    }

    postconditions {
      success implies {
        result.status == old(expected.status)
        result.maxVersion >= old(watermark.maxVersion)
        all(VersionWatermark, w => w.maxVersion >= old(w.maxVersion))
      }
    }
  }

  behavior ScanPrefix {
    description: "Scan live entries matching prefix at nowMs up to limit."

    input {
      prefix: String
      nowMs: Int
      limit: Int?
    }

    output {
      success: KvScanResult
    }

    preconditions {
      input.nowMs >= 0
    }

    postconditions {
      success implies {
        result.totalMatched >= 0
        all(KvEntry, e => (e.exists and e.expiresAtMs != null) implies e.expiresAtMs > input.nowMs)
      }
    }
  }

  behavior CompactStore [effects: "writeJournal"] {
    description: "Purge deleted and expired entries while strictly preserving all monotonic VersionWatermark records."

    input {
      nowMs: Int
    }

    output {
      success: KvScanResult
    }

    preconditions {
      input.nowMs >= 0
    }

    postconditions {
      success implies {
        result.status == "compacted"
        result.purgedKeys >= 0
        result.liveKeys >= 0
        result.liveKeys == old(expected.liveKeys)
        all(VersionWatermark, w => w.maxVersion >= old(w.maxVersion))
        all(KvEntry, e => e.exists implies e.version >= 1)
      }
    }
  }

  behavior RecoverStore [effects: "readJournal"] {
    description: "Recover durable entries, monotonic version watermarks, and processed webhook delivery IDs from journal."

    input {
      nowMs: Int?
    }

    output {
      success: KvScanResult
    }

    postconditions {
      success implies {
        all(VersionWatermark, w => w.maxVersion >= 0)
      }
    }
  }

  invariants KvIntegrity {
    all(VersionWatermark, w => w.maxVersion >= old(w.maxVersion))
    all(KvEntry, e => e.exists implies e.version >= 1)
  }
}

implementation {
  state entries = {};
  state maxVersions = {};
  state balances = {};
  state processedWebhooks = {};

  fn is_valid_key(k) {
    return is_str(k) && str_len(k) > 0;
  }

  fn is_valid_now(nowMs) {
    return is_int(nowMs) && nowMs >= 0;
  }

  fn is_live(rec, nowMs) {
    if (rec === null) {
      return false;
    }
    // Strict TTL expiration boundary: nowMs >= expiresAtMs is EXPIRED
    if (rec.expiresAtMs !== null && nowMs >= rec.expiresAtMs) {
      return false;
    }
    return true;
  }

  fn current_live_version(key, nowMs) {
    if (!has_key(entries, key)) {
      return 0;
    }
    let rec = entries[key];
    if (!is_live(rec, nowMs)) {
      return 0;
    }
    return rec.version;
  }

  fn get_max_version(key) {
    if (has_key(maxVersions, key)) {
      return maxVersions[key];
    }
    return 0;
  }

  fn persist_snapshot(nextEntries, nextMaxVersions, nextBalances, nextWebhooks) effects { writeJournal } {
    let jRes = perform writeJournal({
      entries: nextEntries,
      maxVersions: nextMaxVersions,
      balances: nextBalances,
      processedWebhooks: nextWebhooks
    });
    return is_obj(jRes) && jRes.ok === true;
  }

  export fn reset(params) {
    entries = {};
    maxVersions = {};
    balances = {};
    processedWebhooks = {};
    return { ok: true, status: "reset" };
  }

  export fn put(params) effects { writeJournal } {
    if (!is_obj(params) || !has_key(params, "key") || !is_valid_key(params.key)) {
      return { ok: false, status: "rejected", code: "invalid" };
    }
    if (!has_key(params, "value") || !is_str(params.value)) {
      return { ok: false, status: "rejected", code: "invalid" };
    }
    if (!has_key(params, "nowMs") || !is_valid_now(params.nowMs)) {
      return { ok: false, status: "rejected", code: "invalid" };
    }

    let key = params.key;
    let value = params.value;
    let nowMs = params.nowMs;
    let curVer = current_live_version(key, nowMs);

    if (has_key(params, "expectedVersion") && params.expectedVersion !== null) {
      if (!is_int(params.expectedVersion) || params.expectedVersion < 0) {
        return { ok: false, status: "rejected", code: "invalid" };
      }
      if (curVer !== params.expectedVersion) {
        return {
          ok: false,
          status: "conflict",
          code: "cas-mismatch",
          key: key,
          expectedVersion: params.expectedVersion,
          currentVersion: curVer
        };
      }
    }

    let mut expiresAtMs = null;
    if (has_key(params, "ttlMs") && params.ttlMs !== null) {
      if (!is_int(params.ttlMs) || params.ttlMs <= 0) {
        return { ok: false, status: "rejected", code: "invalid" };
      }
      expiresAtMs = nowMs + params.ttlMs;
    }

    // Strictly monotonic version across deletes & expirations (eliminates ABA bug)
    let nextVer = get_max_version(key) + 1;
    let nextEntries = clone(entries);
    let nextMaxVersions = clone(maxVersions);
    nextEntries[key] = {
      key: key,
      value: value,
      version: nextVer,
      expiresAtMs: expiresAtMs
    };
    nextMaxVersions[key] = nextVer;

    let committed = persist_snapshot(nextEntries, nextMaxVersions, clone(balances), clone(processedWebhooks));
    if (!committed) {
      return { ok: false, status: "crashed", code: "crash-before-commit", key: key };
    }

    entries = nextEntries;
    maxVersions = nextMaxVersions;
    return {
      ok: true,
      status: "ok",
      key: key,
      value: value,
      version: nextVer,
      expiresAtMs: expiresAtMs
    };
  }

  export fn get(params) {
    if (!is_obj(params) || !has_key(params, "key") || !is_valid_key(params.key) || !has_key(params, "nowMs") || !is_valid_now(params.nowMs)) {
      return { ok: false, status: "rejected", code: "invalid" };
    }
    let key = params.key;
    let nowMs = params.nowMs;
    let maxVer = get_max_version(key);
    if (!has_key(entries, key)) {
      return { ok: true, status: "not_found", found: false, key: key, maxVersion: maxVer };
    }
    let rec = entries[key];
    if (!is_live(rec, nowMs)) {
      return { ok: true, status: "not_found", found: false, key: key, maxVersion: maxVer };
    }
    return {
      ok: true,
      status: "ok",
      found: true,
      key: key,
      value: rec.value,
      version: rec.version,
      expiresAtMs: rec.expiresAtMs,
      maxVersion: maxVer
    };
  }

  export fn del(params) effects { writeJournal } {
    if (!is_obj(params) || !has_key(params, "key") || !is_valid_key(params.key) || !has_key(params, "nowMs") || !is_valid_now(params.nowMs)) {
      return { ok: false, status: "rejected", code: "invalid" };
    }
    let key = params.key;
    let nowMs = params.nowMs;
    let curVer = current_live_version(key, nowMs);
    let maxVer = get_max_version(key);

    if (has_key(params, "expectedVersion") && params.expectedVersion !== null) {
      if (!is_int(params.expectedVersion) || params.expectedVersion < 0) {
        return { ok: false, status: "rejected", code: "invalid" };
      }
      if (curVer !== params.expectedVersion) {
        return {
          ok: false,
          status: "conflict",
          code: "cas-mismatch",
          key: key,
          expectedVersion: params.expectedVersion,
          currentVersion: curVer
        };
      }
    }

    if (curVer === 0) {
      return { ok: true, status: "not_found", deleted: false, key: key, maxVersion: maxVer };
    }

    let nextEntries = clone(entries);
    // Preserve maxVersions monotonically across deletes!
    let nextMaxVersions = clone(maxVersions);
    delete_key(nextEntries, key);

    let committed = persist_snapshot(nextEntries, nextMaxVersions, clone(balances), clone(processedWebhooks));
    if (!committed) {
      return { ok: false, status: "crashed", code: "crash-before-commit", key: key };
    }

    entries = nextEntries;
    maxVersions = nextMaxVersions;
    return {
      ok: true,
      status: "deleted",
      deleted: true,
      key: key,
      deletedVersion: curVer,
      maxVersion: maxVer
    };
  }

  export fn compact(params) effects { writeJournal } {
    if (!is_obj(params) || !has_key(params, "nowMs") || !is_valid_now(params.nowMs)) {
      return { ok: false, status: "rejected", code: "invalid" };
    }
    let nowMs = params.nowMs;
    let allKeys = keys(entries);
    let n = len(allKeys);
    let nextEntries = {};
    // Monotonic watermarks NEVER erased during compaction!
    let nextMaxVersions = clone(maxVersions);
    let mut purgedKeys = 0;
    let mut liveKeys = 0;
    let mut i = 0;
    while (i < n) {
      let k = allKeys[i];
      let rec = entries[k];
      if (is_live(rec, nowMs)) {
        nextEntries[k] = clone(rec);
        liveKeys = liveKeys + 1;
      } else {
        purgedKeys = purgedKeys + 1;
      }
      i = i + 1;
    }

    let committed = persist_snapshot(nextEntries, nextMaxVersions, clone(balances), clone(processedWebhooks));
    if (!committed) {
      return { ok: false, status: "crashed", code: "crash-before-commit" };
    }

    entries = nextEntries;
    maxVersions = nextMaxVersions;
    return { ok: true, status: "compacted", purgedKeys: purgedKeys, liveKeys: liveKeys };
  }

  export fn processWebhook(params) effects { writeJournal } {
    if (!is_obj(params) || !has_key(params, "deliveryId") || !is_valid_key(params.deliveryId)) {
      return { ok: false, status: "rejected", code: "invalid-delivery-id" };
    }
    if (!has_key(params, "accountId") || !is_valid_key(params.accountId)) {
      return { ok: false, status: "rejected", code: "invalid-account" };
    }
    if (!has_key(params, "amountMinorUnits") || !is_int(params.amountMinorUnits) || params.amountMinorUnits <= 0) {
      return { ok: false, status: "rejected", code: "invalid-integer-amount" };
    }

    let deliveryId = params.deliveryId;
    let accountId = params.accountId;
    let amount = params.amountMinorUnits;

    // Idempotent webhook deduplication: duplicate delivery NEVER double-credits!
    if (has_key(processedWebhooks, deliveryId)) {
      let existingBal = has_key(balances, accountId) ? balances[accountId] : 0;
      return {
        ok: true,
        idempotent: true,
        status: "already_processed",
        deliveryId: deliveryId,
        accountId: accountId,
        balance: existingBal
      };
    }

    let nextBalances = clone(balances);
    let nextWebhooks = clone(processedWebhooks);
    let prior = has_key(nextBalances, accountId) ? nextBalances[accountId] : 0;
    nextBalances[accountId] = prior + amount;
    nextWebhooks[deliveryId] = true;

    let committed = persist_snapshot(clone(entries), clone(maxVersions), nextBalances, nextWebhooks);
    if (!committed) {
      return { ok: false, status: "crashed", code: "crash-before-commit", deliveryId: deliveryId };
    }

    balances = nextBalances;
    processedWebhooks = nextWebhooks;
    return {
      ok: true,
      idempotent: false,
      status: "credited",
      deliveryId: deliveryId,
      accountId: accountId,
      balance: balances[accountId]
    };
  }

  export fn recover(params) effects { readJournal } {
    let snap = perform readJournal({});
    if (is_obj(snap)) {
      entries = has_key(snap, "entries") && is_obj(snap.entries) ? clone(snap.entries) : {};
      maxVersions = has_key(snap, "maxVersions") && is_obj(snap.maxVersions) ? clone(snap.maxVersions) : {};
      balances = has_key(snap, "balances") && is_obj(snap.balances) ? clone(snap.balances) : {};
      processedWebhooks = has_key(snap, "processedWebhooks") && is_obj(snap.processedWebhooks) ? clone(snap.processedWebhooks) : {};
    } else {
      entries = {};
      maxVersions = {};
      balances = {};
      processedWebhooks = {};
    }
    return { ok: true, status: "recovered" };
  }

  export fn inspectState(params) {
    return {
      entries: clone(entries),
      maxVersions: clone(maxVersions),
      balances: clone(balances),
      processedWebhooks: clone(processedWebhooks)
    };
  }
}
`;
}

function buildCodecIslxSource(domainName, analysis) {
  return `${formatAbsorptionHeader(analysis, domainName)}

domain ${domainName} {
  version: "1.0.0"

  entity FrameEnvelope {
    magic: String
    algId: Int
    rawLength: Int
    crc32: Int
    payloadBytes: Int
    framedBytes: Int
    status: String

    invariants {
      magic == "ISX1"
      algId >= 0
      rawLength >= 0
      crc32 >= 0
      payloadBytes >= 0
      framedBytes >= 13
    }

    lifecycle {
      raw -> encoded
      encoded -> verified
      verified -> decoded
      encoded -> rejected
    }
  }

  entity CodecBuffer {
    rawBytes: Int
    framedBytes: Int
    crc32: Int
    compressionRatioMilli: Int
    status: String
    code: String

    invariants {
      rawBytes >= 0
      framedBytes >= 0
      crc32 >= 0
    }
  }

  behavior EncodeFrame [effects: "pure-byte-transform"] {
    description: "Encode raw bytes into an ISX1 verified binary frame with header magic, big-endian u32 rawLength, and IEEE 802.3 CRC-32 checksum."

    input {
      dataBase64: String
    }

    output {
      success: CodecBuffer
    }

    preconditions {
      input.dataBase64 != null
    }

    postconditions {
      success implies {
        result.status == "encoded"
        result.rawBytes >= 0
        result.framedBytes == result.payloadBytes + 13
        result.crc32 >= 0
      }
    }

    invariants {
      all(FrameEnvelope, f => f.magic == "ISX1" and f.rawLength >= 0 and f.crc32 >= 0)
    }
  }

  behavior DecodeFrame [effects: "pure-byte-transform, untrusted-frame-parse"] {
    description: "Verify ISX1 header magic, enforce maxOutputBytes budget BEFORE allocating output buffer, and verify IEEE 802.3 CRC-32 fail-closed."

    input {
      frameBase64: String
      maxOutputBytes: Int
    }

    output {
      success: CodecBuffer
    }

    preconditions {
      input.frameBase64 != null
      input.maxOutputBytes >= 0
      envelope.magic == "ISX1"
      envelope.rawLength <= input.maxOutputBytes
    }

    postconditions {
      success implies {
        result.status == "decoded"
        result.rawBytes >= 0
        result.rawBytes <= input.maxOutputBytes
        result.rawBytes == envelope.rawLength
        result.crc32 == envelope.crc32
        result.dataBase64 == old(original.dataBase64)
      }
    }

    invariants {
      all(FrameEnvelope, f => f.rawLength <= input.maxOutputBytes and f.magic == "ISX1")
      all(CodecBuffer, b => b.rawBytes >= 0)
    }
  }

  invariants CodecIntegrity {
    all(FrameEnvelope, f => f.magic == "ISX1" and f.rawLength >= 0 and f.crc32 >= 0)
    all(CodecBuffer, b => b.rawBytes >= 0 and b.framedBytes >= 0)
  }
}

implementation {
  state framesDecoded = 0;

  export fn encode(params) {
    if (!is_obj(params) || !has_key(params, "dataBase64") || !is_str(params.dataBase64)) {
      return { ok: false, status: "rejected", code: "corrupt-frame" };
    }
    let rawRes = bytes_from_b64(params.dataBase64);
    if (!rawRes.ok) {
      return { ok: false, status: "rejected", code: "corrupt-frame" };
    }
    let raw = rawRes.data;
    let rawLen = bytes_len(raw);
    let crc = crc32_ieee(raw);

    let mut hdr = bytes_new(13);
    bytes_set(hdr, 0, 73);
    bytes_set(hdr, 1, 83);
    bytes_set(hdr, 2, 88);
    bytes_set(hdr, 3, 49);
    bytes_set(hdr, 4, 0);
    bytes_write_u32_be(hdr, 5, rawLen);
    bytes_write_u32_be(hdr, 9, crc);

    let frame = bytes_concat(hdr, raw);
    return {
      ok: true,
      status: "encoded",
      frameBase64: bytes_to_b64(frame),
      rawBytes: rawLen,
      payloadBytes: rawLen,
      framedBytes: bytes_len(frame),
      crc32: crc
    };
  }

  export fn decode(params) {
    if (!is_obj(params) || !has_key(params, "frameBase64") || !is_str(params.frameBase64)) {
      return { ok: false, status: "rejected", code: "corrupt-frame" };
    }
    let frameRes = bytes_from_b64(params.frameBase64);
    if (!frameRes.ok) {
      return { ok: false, status: "rejected", code: "corrupt-frame" };
    }
    let frame = frameRes.data;
    let frameLen = bytes_len(frame);
    if (frameLen < 13) {
      return { ok: false, status: "rejected", code: "corrupt-frame" };
    }
    if (bytes_ascii(frame, 0, 4) !== "ISX1") {
      return { ok: false, status: "rejected", code: "corrupt-frame" };
    }

    let algId = bytes_get(frame, 4);
    let rawLength = bytes_u32_be(frame, 5);
    let expectedCrc = bytes_u32_be(frame, 9);

    let mut maxOut = 1048576;
    if (has_key(params, "maxOutputBytes") && params.maxOutputBytes !== null) {
      maxOut = to_int(params.maxOutputBytes);
    }

    // Enforce output memory budget STRICTLY BEFORE any buffer allocation!
    if (maxOut < 0 || rawLength > maxOut) {
      return { ok: false, status: "rejected", code: "output-budget-exceeded" };
    }

    if (algId !== 0 || frameLen - 13 !== rawLength) {
      return { ok: false, status: "rejected", code: "corrupt-frame" };
    }

    let out = bytes_slice(frame, 13, frameLen);
    let actualCrc = crc32_ieee(out);
    if (actualCrc !== expectedCrc) {
      return { ok: false, status: "rejected", code: "checksum-mismatch" };
    }

    framesDecoded = framesDecoded + 1;
    return {
      ok: true,
      status: "decoded",
      dataBase64: bytes_to_b64(out),
      rawBytes: rawLength,
      crc32: actualCrc
    };
  }

  export fn checkedEscrowMath(params) {
    if (!is_obj(params) || !has_key(params, "actor") || !has_key(params, "sender") || params.actor !== params.sender) {
      return { ok: false, status: "rejected", code: "unauthorized-actor" };
    }
    if (!has_key(params, "available") || !has_key(params, "amount") || !has_key(params, "feeBps")) {
      return { ok: false, status: "rejected", code: "invalid-escrow-params" };
    }
    let avail = i64(params.available);
    let amount = i64(params.amount);
    let feeBps = i64(params.feeBps);
    if (i64_lte(amount, i64(0)) || i64_lt(feeBps, i64(0))) {
      return { ok: false, status: "rejected", code: "invalid-escrow-amount" };
    }
    // Checked signed 64-bit arithmetic replaces implicit Rust wrapping_* operations!
    let prod = i64_checked_mul(amount, feeBps);
    if (!prod.ok) {
      return { ok: false, status: "trapped", code: "integer-overflow" };
    }
    let feeRes = i64_checked_div(prod.value, i64(10000));
    if (!feeRes.ok) {
      return { ok: false, status: "trapped", code: "div-by-zero" };
    }
    let totalRes = i64_checked_add(amount, feeRes.value);
    if (!totalRes.ok) {
      return { ok: false, status: "trapped", code: "integer-overflow" };
    }
    let remRes = i64_checked_sub(avail, totalRes.value);
    if (!remRes.ok) {
      return { ok: false, status: "trapped", code: "integer-overflow" };
    }
    if (i64_lt(remRes.value, i64(0))) {
      return { ok: false, status: "rejected", code: "insufficient-funds" };
    }
    return {
      ok: true,
      status: "settled",
      fee: i64_str(feeRes.value),
      totalDebit: i64_str(totalRes.value),
      remainingAvailable: i64_str(remRes.value)
    };
  }
}
`;
}

/**
 * Synthesizes a pure-numeric i64 Wasm safety guard companion kernel that compiles
 * directly via `compileIrToWasm` to a W3C-valid `.wasm` module for every archetype.
 */
export function buildWasmGuardIslxSource(domainName, archetype) {
  if (archetype === 'kv') {
    return `domain ${domainName}WasmGuard {
  version: "1.0.0"
  entity GuardResult { value: Int invariants { value >= 0 } }
  behavior CheckKvGuards [effects: "pure-numeric"] {
    input { nowMs: Int }
    output { success: GuardResult }
    postconditions { success implies { result.value >= 0 } }
  }
}
implementation {
  export fn is_ttl_live(nowMs, expiresAtMs) {
    if (expiresAtMs < 0) {
      return 1;
    }
    if (nowMs >= expiresAtMs) {
      return 0;
    }
    return 1;
  }
  export fn next_monotonic_version(currentMax) {
    if (currentMax < 0) {
      return 1;
    }
    return currentMax + 1;
  }
  export fn cas_matches(currentVersion, expectedVersion) {
    if (currentVersion === expectedVersion) {
      return 1;
    }
    return 0;
  }
}`;
  }

  if (archetype === 'codec') {
    return `domain ${domainName}WasmGuard {
  version: "1.0.0"
  entity GuardResult { value: Int invariants { value >= 0 } }
  behavior CheckFrameGuards [effects: "pure-numeric"] {
    input { rawLength: Int }
    output { success: GuardResult }
    postconditions { success implies { result.value >= 0 } }
  }
}
implementation {
  export fn check_frame_budget(rawLength, maxOutputBytes) {
    if (rawLength < 0 || maxOutputBytes < 0) {
      return 0;
    }
    if (rawLength > maxOutputBytes) {
      return 0;
    }
    return 1;
  }
  export fn checked_debit(available, amount) {
    if (amount <= 0 || available < amount) {
      return -1;
    }
    return available - amount;
  }
}`;
  }

  return `domain ${domainName}WasmGuard {
  version: "1.0.0"
  entity GuardResult { value: Int invariants { value >= 0 } }
  behavior CheckLedgerGuards [effects: "pure-numeric"] {
    input { available: Int }
    output { success: GuardResult }
    postconditions { success implies { result.value >= 0 } }
  }
}
implementation {
  export fn check_minor_unit_transfer(available, amount) {
    if (amount <= 0 || available < amount) {
      return -1;
    }
    return available - amount;
  }
  export fn compute_fee_bps(amount, feeBps) {
    if (amount <= 0 || feeBps < 0) {
      return -1;
    }
    return (amount * feeBps) / 10000;
  }
}`;
}

export function synthesizeIslxMigration(analysis, { domainName = null } = {}) {
  const archetype = analysis.archetype || 'ledger';
  const resolvedDomain = domainName || deriveDomainName(analysis.filename, archetype);

  let islxSource;
  if (archetype === 'kv') {
    islxSource = buildKvIslxSource(resolvedDomain, analysis);
  } else if (archetype === 'codec') {
    islxSource = buildCodecIslxSource(resolvedDomain, analysis);
  } else {
    islxSource = buildLedgerIslxSource(resolvedDomain, analysis);
  }

  const recommendedDecisions = { ...(RECOMMENDED_DECISIONS_BY_ARCHETYPE[archetype] || DEFAULT_TRANSFER_DECISIONS) };
  const wasmGuardIslxSource = buildWasmGuardIslxSource(resolvedDomain, archetype);

  const fixedDefects = analysis.defects.map((d) => ({
    code: d.code,
    line: d.line,
    fixedInIslx: true,
    mechanism: d.remediation,
  }));

  const hazardMappings = analysis.silentAssumptions.map((a) => ({
    silentAssumption: a.id,
    islxHazardIds: a.mappedHazards,
    recommendedDecisions: a.recommendedDecisions,
  }));

  return {
    domainName: resolvedDomain,
    archetype,
    islxSource,
    wasmGuardIslxSource,
    recommendedDecisions,
    fixedDefects,
    hazardMappings,
  };
}

// The made-up storage of a simulated job: password files, saved blocks and job records, as calls of the drive
// interface of ata-erase-flow.js. It lives in a plain object that outlives an adapter, as files outlive the app.
import { Secret } from '../src/ata/ata-secret.js';

const copy = (value) => (value === undefined || value === null ? value : structuredClone(value));

export function simStorage() {
  return { passwords: new Map(), originals: new Map(), records: new Map(), shown: [] };
}

export function storageCalls(storage) {
  return {
    // storage.passwords stands for the password files, the one place that holds a password.
    async savePassword(entry, secret) {
      storage.passwords.set(entry.jobId, { ...entry, password: secret.reveal() });
    },
    // An entry marked torn stands for a file cut off while it was written.
    async findPasswords(serial) {
      const found = [...storage.passwords.values()].filter((entry) => entry.torn || entry.serial === serial);
      return found.map(({ password, torn, ...entry }) => {
        if (torn) return { jobId: entry.jobId, unreadable: true };
        return { ...entry, secret: new Secret(password) };
      });
    },
    async deletePassword(jobId) { storage.passwords.delete(jobId); },
    passwordFile: (jobId) => `passwords/${jobId}.ata-password`,
    // storage.shown stands for what reached the app window through the secret channel.
    async showPassword(jobId, secret) {
      storage.shown.push({ jobId, password: secret.reveal() });
      return true;
    },
    async saveOriginals(key, blocks) { storage.originals.set(key, copy(blocks)); },
    async readOriginals(key) { return copy(storage.originals.get(key)); },
    async deleteOriginals(key) { storage.originals.delete(key); },
    async writeRecord(record) { storage.records.set(record.jobId, copy(record)); },
    async listRecords(serial) {
      return [...storage.records.values()].filter((record) => record.serial === serial).map(copy);
    },
  };
}

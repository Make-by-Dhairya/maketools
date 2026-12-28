import { cert, initializeApp } from 'firebase-admin/app';
import { FieldValue, getFirestore } from 'firebase-admin/firestore';
import { createApp } from './app.js';

const raw = process.env.FIREBASE_SERVICE_ACCOUNT;
if (!raw) throw new Error('FIREBASE_SERVICE_ACCOUNT is not set');
initializeApp({ credential: cert(JSON.parse(raw.trim().startsWith('{') ? raw : Buffer.from(raw, 'base64').toString())) });
const col = getFirestore().collection('make_config');

const store = {
  list: async () => (await col.listDocuments()).map((d) => d.id),
  get: async (site) => (await col.doc(site).get()).data() || {},
  set: (site, name, entry) => col.doc(site).set({ [name]: entry ?? FieldValue.delete() }, { merge: true }),
};
const origins = (process.env.ORIGINS || 'https://maketools.web.app,https://maketools.firebaseapp.com').split(',');

createApp({ password: process.env.ADMIN_PASSWORD, origins, store })
  .listen(process.env.PORT || 8080, () => console.log('maketools-api ready'));

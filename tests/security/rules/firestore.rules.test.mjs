/*
 * ValiDate – Firestore rules regression tests (Firebase Emulator only, never production).
 *
 * Requirements: Node.js 18+, Java 11+, Firebase CLI.
 *   cd tests/security/rules
 *   npm install
 *   npx firebase emulators:exec --only firestore --project demo-validate "npm test"
 *
 * The "demo-" project id makes the emulator refuse to talk to any real Firebase project.
 */
import { readFileSync } from 'node:fs';
import { after, before, beforeEach, describe, it } from 'node:test';
import {
    assertFails, assertSucceeds, initializeTestEnvironment
} from '@firebase/rules-unit-testing';
import { doc, getDoc, setDoc, deleteDoc, collection, query, where, getDocs } from 'firebase/firestore';

let env;
const today = '2026-12-20';
const profile = (uid, extra = {}) => ({
    id: uid, fullName: 'Test ' + uid, email: `${uid}@test.dev`, role: 'user', status: 'active',
    createdAt: today, lastActiveAt: today, loginCount: 0, calendarPromptHandled: false,
    calendarConnected: false, reminderDefaultDays: 30, isDemo: false, ...extra
});
const item = (id, userId, extra = {}) => ({
    id, userId, productName: 'מקרר', storeName: 'חנות', category: 'appliances', price: 100,
    purchaseDate: today, warrantyMonths: 12, expiryDate: '2027-12-20', hasWarranty: true, notes: '',
    receiptImage: 'data:image/jpeg;base64,AAAA', calendarExported: true, createdAt: today, ...extra
});
const sub = (id, userId, extra = {}) => ({
    id, userId, serviceName: 'Netflix', amount: 50, billingCycle: 'monthly', customDays: 30,
    nextBillingDate: '2027-01-01', category: 'streaming', reminderDays: 7, notes: '',
    calendarExported: true, createdAt: today, ...extra
});
const log = (id, userId, type = 'receipt_added') => ({
    id, userId, userName: 'Test', type, label: 'x', details: 'y', timestamp: '2026-12-20T10:00:00'
});

const as = uid => env.authenticatedContext(uid, { email: `${uid}@test.dev` }).firestore();
const anon = () => env.unauthenticatedContext().firestore();

before(async () => {
    env = await initializeTestEnvironment({
        projectId: 'demo-validate',
        firestore: { rules: readFileSync(new URL('../../../firestore.rules', import.meta.url), 'utf8') }
    });
});
after(async () => { await env.cleanup(); });
beforeEach(async () => {
    await env.clearFirestore();
    await env.withSecurityRulesDisabled(async ctx => {
        const db = ctx.firestore();
        await setDoc(doc(db, 'users/alice'), profile('alice'));
        await setDoc(doc(db, 'users/bob'), profile('bob'));
        await setDoc(doc(db, 'users/mallory'), profile('mallory', { status: 'suspended' }));
        await setDoc(doc(db, 'users/ghost'), profile('ghost', { status: 'deleted', fullName: '', email: '' }));
        await setDoc(doc(db, 'users/admin1'), profile('admin1', { role: 'admin' }));
        await setDoc(doc(db, 'admins/admin1'), { note: 'admin' });
        await setDoc(doc(db, 'items/a1'), item('a1', 'alice'));
        await setDoc(doc(db, 'items/b1'), item('b1', 'bob'));
        await setDoc(doc(db, 'items/m1'), item('m1', 'mallory'));
        await setDoc(doc(db, 'subscriptions/as1'), sub('as1', 'alice'));
        await setDoc(doc(db, 'activityLogs/l1'), log('l1', 'alice'));
        await setDoc(doc(db, 'activityLogs/l2'), log('l2', 'alice', 'user_suspended'));
        await setDoc(doc(db, 'config/system'), { defaultReminderDays: 30 });
    });
});

describe('anonymous visitor', () => {
    it('cannot read or write anything', async () => {
        await assertFails(getDoc(doc(anon(), 'users/alice')));
        await assertFails(getDoc(doc(anon(), 'items/a1')));
        await assertFails(setDoc(doc(anon(), 'items/x1'), item('x1', 'alice')));
        await assertFails(getDoc(doc(anon(), 'config/system')));
    });
});

describe('tenant isolation (user vs user)', () => {
    it('reads own data, not another user\'s', async () => {
        await assertSucceeds(getDoc(doc(as('alice'), 'items/a1')));
        await assertFails(getDoc(doc(as('alice'), 'items/b1')));
        await assertFails(getDoc(doc(as('alice'), 'users/bob')));
        await assertSucceeds(getDocs(query(collection(as('alice'), 'items'), where('userId', '==', 'alice'))));
        await assertFails(getDocs(collection(as('alice'), 'items')));
    });
    it('cannot create, change, move or delete another user\'s items', async () => {
        await assertFails(setDoc(doc(as('alice'), 'items/x1'), item('x1', 'bob')));
        await assertFails(setDoc(doc(as('alice'), 'items/b1'), item('b1', 'alice')));
        await assertFails(deleteDoc(doc(as('alice'), 'items/b1')));
        await assertFails(setDoc(doc(as('alice'), 'items/a1'), item('a1', 'bob')));
    });
    it('cannot list users, admins or all activity', async () => {
        await assertFails(getDocs(collection(as('alice'), 'users')));
        await assertFails(getDoc(doc(as('alice'), 'admins/admin1')));
        await assertFails(getDocs(collection(as('alice'), 'activityLogs')));
    });
});

describe('privilege escalation', () => {
    it('cannot make self admin or un-suspend', async () => {
        await assertFails(setDoc(doc(as('alice'), 'users/alice'), profile('alice', { role: 'admin' })));
        await assertFails(setDoc(doc(as('alice'), 'admins/alice'), { x: 1 }));
        await assertFails(setDoc(doc(as('mallory'), 'users/mallory'), profile('mallory', { status: 'active' })));
    });
    it('cannot change email or creation date', async () => {
        await assertFails(setDoc(doc(as('alice'), 'users/alice'), profile('alice', { email: 'other@test.dev' })));
        await assertFails(setDoc(doc(as('alice'), 'users/alice'), profile('alice', { createdAt: '2020-01-01' })));
    });
    it('may change own allowed fields', async () => {
        await assertSucceeds(setDoc(doc(as('alice'), 'users/alice'), profile('alice', { fullName: 'Alice B', loginCount: 3 })));
    });
    it('new profile must be a plain active user with the token email', async () => {
        const db = as('carol');
        await assertFails(setDoc(doc(db, 'users/carol'), profile('carol', { role: 'admin' })));
        await assertFails(setDoc(doc(db, 'users/carol'), profile('carol', { email: 'someone@else.dev' })));
        await assertFails(setDoc(doc(db, 'users/carol'), profile('carol', { isDemo: true })));
        await assertSucceeds(setDoc(doc(db, 'users/carol'), profile('carol')));
    });
    it('deleted account cannot recreate its profile', async () => {
        await assertFails(setDoc(doc(as('ghost'), 'users/ghost'), profile('ghost')));
    });
});

describe('suspended account', () => {
    it('loses access to its data but can read its profile', async () => {
        await assertSucceeds(getDoc(doc(as('mallory'), 'users/mallory')));
        await assertFails(getDoc(doc(as('mallory'), 'items/m1')));
        await assertFails(setDoc(doc(as('mallory'), 'items/m2'), item('m2', 'mallory')));
        await assertFails(setDoc(doc(as('mallory'), 'activityLogs/ml'), log('ml', 'mallory')));
    });
});

describe('input validation', () => {
    it('rejects HTML, unknown fields, wrong types and oversized data', async () => {
        const db = as('alice');
        await assertFails(setDoc(doc(db, 'items/x1'), item('x1', 'alice', { productName: '<img src=x>' })));
        await assertFails(setDoc(doc(db, 'items/x2'), item('x2', 'alice', { isAdmin: true })));
        await assertFails(setDoc(doc(db, 'items/x3'), item('x3', 'alice', { price: '100' })));
        await assertFails(setDoc(doc(db, 'items/x4'), item('x4', 'alice', { notes: 'a'.repeat(2001) })));
        await assertFails(setDoc(doc(db, 'items/x5'), item('x5', 'alice', { receiptImage: 'javascript:alert(1)' })));
        await assertFails(setDoc(doc(db, 'items/x6'), item('x6', 'alice', { receiptImage: 'data:image/jpeg;base64,' + 'A'.repeat(900001) })));
        await assertFails(setDoc(doc(db, 'items/x7'), item('other-id', 'alice')));
        await assertSucceeds(setDoc(doc(db, 'items/x8'), item('x8', 'alice', { expiryDate: null, hasWarranty: false })));
        await assertFails(setDoc(doc(db, 'subscriptions/s9'), sub('s9', 'alice', { billingCycle: 'hourly' })));
        await assertSucceeds(setDoc(doc(db, 'subscriptions/s10'), sub('s10', 'alice')));
    });
});

describe('activity log', () => {
    it('users add their own entries but cannot fake admin actions or edit', async () => {
        const db = as('alice');
        await assertSucceeds(setDoc(doc(db, 'activityLogs/n1'), log('n1', 'alice')));
        await assertFails(setDoc(doc(db, 'activityLogs/n2'), log('n2', 'alice', 'user_suspended')));
        await assertFails(setDoc(doc(db, 'activityLogs/n3'), log('n3', 'bob')));
        await assertFails(setDoc(doc(db, 'activityLogs/l1'), { ...log('l1', 'alice'), details: 'changed' }));
    });
    it('users delete their own entries except admin records', async () => {
        await assertSucceeds(deleteDoc(doc(as('alice'), 'activityLogs/l1')));
        await assertFails(deleteDoc(doc(as('alice'), 'activityLogs/l2')));
    });
});

describe('account deletion', () => {
    it('user deletes own data and profile', async () => {
        const db = as('alice');
        await assertSucceeds(deleteDoc(doc(db, 'items/a1')));
        await assertSucceeds(deleteDoc(doc(db, 'subscriptions/as1')));
        await assertSucceeds(deleteDoc(doc(db, 'users/alice')));
        await assertFails(deleteDoc(doc(db, 'users/bob')));
    });
});

describe('administrator', () => {
    it('reads everything and manages users', async () => {
        const db = as('admin1');
        await assertSucceeds(getDocs(collection(db, 'users')));
        await assertSucceeds(getDocs(collection(db, 'items')));
        await assertSucceeds(getDocs(collection(db, 'activityLogs')));
        await assertSucceeds(setDoc(doc(db, 'users/bob'), profile('bob', { status: 'suspended' })));
        await assertSucceeds(setDoc(doc(db, 'users/bob'), { id: 'bob', fullName: '', email: '', role: 'user', status: 'deleted', createdAt: today }));
        await assertSucceeds(deleteDoc(doc(db, 'items/b1')));
        await assertSucceeds(setDoc(doc(db, 'config/system'), { defaultReminderDays: 14 }));
    });
    it('still cannot write admin markers or invalid data', async () => {
        const db = as('admin1');
        await assertFails(setDoc(doc(db, 'admins/bob'), { x: 1 }));
        await assertFails(setDoc(doc(db, 'config/system'), { evil: true }));
        await assertFails(setDoc(doc(db, 'items/z1'), item('z1', 'bob', { productName: '<b>' })));
    });
});

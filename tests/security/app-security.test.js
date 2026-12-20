/*
 * ValiDate – application security regression tests (run in a browser, local only).
 *
 * How to run:
 *   cd <repo> && python3 -m http.server 8765 --bind 127.0.0.1
 *   open http://127.0.0.1:8765/tests/security/run.html
 *
 * The runner loads index.html in a same-origin frame and runs these tests against it in local demo
 * mode. Nothing here signs in or writes to Firebase: Cloud.push is replaced with a no-op before any
 * test switches the app into its cloud code paths, and downloads are captured instead of saved.
 * The XSS probes below only set a flag on the test window; they are harmless test strings.
 */
window.runAppSecurityTests = async function (w) {
    const results = [];
    const test = async (id, name, fn) => {
        try {
            await fn();
            results.push({ id, name, status: 'PASS' });
        } catch (e) {
            results.push({ id, name, status: 'FAIL', error: String(e && e.message || e) });
        }
    };
    const assert = (cond, msg) => { if (!cond) throw new Error(msg || 'assertion failed'); };
    const d = w.document;
    // The app declares these with const, so they are reachable only by name inside its window
    const SafeData = w.eval('SafeData'), Cloud = w.eval('Cloud'), DB = w.eval('DB'), State = w.eval('State');

    // --- Test isolation: never talk to Firebase, capture downloads ---
    Cloud.push = function () {};
    Cloud.enabled = false;
    const captured = [];
    const realCreate = w.URL.createObjectURL;
    w.URL.createObjectURL = blob => { captured.push(blob); return 'blob:test'; };
    w.URL.revokeObjectURL = () => {};
    w.HTMLAnchorElement.prototype.click = function () {};
    const lastDownloadText = async () => (captured.length ? await captured[captured.length - 1].text() : '');

    // Harmless probes: if any of them ever runs, it sets w.__pwned
    const PROBES = [
        '<img src=x onerror="window.__pwned=1">',
        '"><svg onload="window.__pwned=1">',
        "x');window.__pwned=1;//",
        'x&#39;);window.__pwned=1;//',
        '`${window.__pwned=1}`',
        '</textarea><script>window.__pwned=1</script>'
    ];
    const probe = PROBES.join(' | ');

    // ---------- SafeData (trust boundary for cloud data) ----------
    await test('SEC-T01', 'SafeData.text removes HTML/handler-breaking characters', () => {
        PROBES.forEach(p => {
            const out = SafeData.text(p, 500);
            assert(!/[<>"'`\\]/.test(out), 'dangerous character left in: ' + out);
            assert(!/&[#A-Za-z]/.test(out), 'entity start left in: ' + out);
        });
        assert(SafeData.text('a'.repeat(900), 100).length === 100, 'length not limited');
    });

    await test('SEC-T02', 'SafeData.item drops bad ids and coerces types', () => {
        assert(SafeData.item({ id: "x');alert(1)//", userId: 'u1' }) === null, 'bad id accepted');
        assert(SafeData.item({ id: 'i1', userId: '../admins' }) === null, 'bad userId accepted');
        const it = SafeData.item({ id: 'i1', userId: 'u1', productName: probe, price: '1);alert(1', receiptImage: 'javascript:alert(1)', hasWarranty: 'yes', purchaseDate: '2026-13-45x', createdAt: '2026-01-01' });
        assert(it.price === 0, 'price not coerced');
        assert(it.receiptImage === null, 'javascript: image accepted');
        assert(it.hasWarranty === false, 'non-boolean accepted');
        assert(it.purchaseDate === null, 'invalid date accepted');
        assert(!/[<>"']/.test(it.productName), 'productName not cleaned');
    });

    await test('SEC-T03', 'SafeData.image accepts only image data URLs', () => {
        assert(SafeData.image('data:image/jpeg;base64,AAAA') !== null, 'jpeg rejected');
        assert(SafeData.image('data:text/html;base64,PHNjcmlwdD4=') === null, 'text/html accepted');
        assert(SafeData.image('data:image/svg+xml;utf8,%3Csvg%3E\'onload') === null, 'quote in svg accepted');
        assert(SafeData.image('https://evil.example/x.png') === null, 'remote URL accepted');
    });

    await test('SEC-T04', 'SafeData.user keeps only present keys and fails closed on unknown status', () => {
        const u = SafeData.user({ id: 'u1', fullName: 'A', status: 'superuser', role: 'owner', extra: 1 });
        assert(u.status === 'suspended', 'unknown status not treated as suspended');
        assert(u.role === 'user', 'unknown role not downgraded');
        assert(!('extra' in u) && !('isDemo' in u), 'unexpected keys present');
    });

    // ---------- Rendering hostile cloud data (stored XSS against the admin) ----------
    await test('SEC-T05', 'Hostile cloud data renders as text on every admin and user screen', async () => {
        const savedData = DB.data, savedMode = DB.mode, savedAdmin = Cloud.isAdmin, savedUser = State.currentUserId;
        try {
            const raw = {
                users: [
                    { id: 'adm1', fullName: 'Admin', email: 'a@x.co', role: 'admin', status: 'active', createdAt: '2026-01-01', lastActiveAt: '2026-01-01', loginCount: 1 },
                    { id: 'evil1', fullName: probe, email: probe, role: 'user', status: 'active', createdAt: '2026-01-01', lastActiveAt: '2026-01-01', loginCount: probe }
                ],
                items: [{ id: 'itm1', userId: 'evil1', productName: probe, storeName: probe, category: probe, price: probe, purchaseDate: '2026-01-01', warrantyMonths: 12, expiryDate: '2027-01-01', hasWarranty: true, notes: probe, receiptImage: '" onerror="window.__pwned=1', createdAt: '2026-01-01' }],
                subscriptions: [{ id: 'sub1', userId: 'evil1', serviceName: probe, amount: probe, billingCycle: probe, nextBillingDate: '2027-01-01', category: probe, reminderDays: 7, notes: probe, createdAt: '2026-01-01' }],
                activityLogs: [{ id: 'act1', userId: 'evil1', userName: probe, type: probe, label: probe, details: probe, timestamp: '2026-12-01T10:00:00' }]
            };
            DB.mode = 'cloud';
            Cloud.isAdmin = true;
            DB.data = {
                users: SafeData.list(raw.users, SafeData.user),
                items: SafeData.list(raw.items, SafeData.item),
                subscriptions: SafeData.list(raw.subscriptions, SafeData.subscription),
                activityLogs: SafeData.list(raw.activityLogs, SafeData.log),
                systemSettings: { defaultReminderDays: 30 }
            };
            State.currentUserId = 'adm1';
            State.adminDateRange = 'all';
            const screens = ['overview', 'users', 'warranties-stats', 'subs-stats', 'analytics', 'activity', 'admin-settings'];
            for (const sc of screens) {
                State.adminScreen = sc;
                w.render();
                await new Promise(r => setTimeout(r, 30));
                assert(d.querySelectorAll('#app-root [onerror], #app-root [onload], #app-root script').length === 0, 'injected handler/script on ' + sc);
            }
            State.selectedAdminUserId = 'evil1';
            State.adminScreen = 'user-profile';
            w.render();
            await new Promise(r => setTimeout(r, 30));
            assert(d.querySelectorAll('#app-root [onerror], #app-root [onload], #app-root script').length === 0, 'injected on user-profile');
            // The user's own screens with the same hostile data
            Cloud.isAdmin = false;
            DB.data.users[1].role = 'user';
            State.currentUserId = 'evil1';
            for (const sc of ['archive', 'settings']) {
                State.userScreen = sc;
                w.render();
                await new Promise(r => setTimeout(r, 30));
                assert(d.querySelectorAll('#app-root [onerror], #app-root [onload], #app-root script').length === 0, 'injected on ' + sc);
            }
            State.selectedItemId = 'itm1'; State.userScreen = 'item-detail'; w.render();
            State.selectedSubId = 'sub1'; State.userScreen = 'sub-detail'; w.render();
            await new Promise(r => setTimeout(r, 50));
            assert(!w.__pwned, 'a probe executed');
        } finally {
            DB.data = savedData; DB.mode = savedMode; Cloud.isAdmin = savedAdmin; State.currentUserId = savedUser;
            State.userScreen = savedUser ? 'archive' : 'auth';
            w.render();
        }
    });

    // ---------- Access control in the app ----------
    await test('SEC-T06', 'Demo admin account can never open the admin screens', () => {
        DB.mode = 'local';
        w.setCurrentUser('usr_admin_01');
        assert(State.currentUserId === null, 'demo admin was signed in');
        const fakeAdmin = { id: 'x', role: 'admin' };
        assert(w.isAdminSession(fakeAdmin) === false, 'local admin treated as admin session');
        Cloud.isAdmin = false;
        DB.mode = 'cloud';
        assert(w.isAdminSession(fakeAdmin) === false, 'role field alone grants admin');
        DB.mode = 'local';
    });

    await test('SEC-T07', 'Admin cannot suspend or delete an admin account', () => {
        const admin = DB.data.users.find(u => u.role === 'admin');
        const before = admin.status;
        w.toggleSuspendUser(admin.id, 'suspended');
        assert(admin.status === before, 'admin was suspended');
        const count = DB.data.users.length;
        w.executeAdminDeleteUser(admin.id);
        assert(DB.data.users.length === count, 'admin was deleted');
    });

    // ---------- Input validation ----------
    await test('SEC-T08', 'Password policy rejects weak passwords', () => {
        const weak = ['', '1234567', 'abcdefgh', '12345678', 'aaaaaaa1x'.slice(0, 7), 'roiroi12', 'password1'];
        assert(w.checkPasswordStrength('abc12345', 'a@b.co') === null, 'good password rejected');
        assert(w.checkPasswordStrength('abcdefgh', 'a@b.co'), 'letters-only accepted');
        assert(w.checkPasswordStrength('12345678', 'a@b.co'), 'digits-only accepted');
        assert(w.checkPasswordStrength('roiroi12', 'roiroi@x.com'), 'password containing email accepted');
        assert(w.checkPasswordStrength('password1', 'a@b.co'), 'common password accepted');
        assert(weak.length > 0);
    });

    await test('SEC-T09', 'Saved receipts are cleaned and bounded', () => {
        DB.mode = 'local';
        w.handleQuickLogin && w.setCurrentUser('usr_demo_01');
        State.editingItem = null;
        State.draftReceipt = w.newDraftReceipt({ productName: probe + 'x'.repeat(400), storeName: probe, price: '1e12', purchaseDate: 'bad', hasWarranty: true, warrantyMonths: 99999, expiryDate: '', notes: probe, imageData: 'javascript:alert(1)' });
        w.saveConfirmedReceipt({ preventDefault() {} });
        const it = DB.data.items[0];
        assert(!/[<>"']/.test(it.productName + it.storeName + it.notes), 'HTML characters saved');
        assert(it.productName.length <= 200, 'productName too long');
        assert(it.price <= 100000000, 'price not bounded');
        assert(/^\d{4}-\d{2}-\d{2}$/.test(it.purchaseDate), 'invalid purchase date saved');
        assert(it.expiryDate === null, 'empty expiry saved as string');
        assert(it.warrantyMonths <= 1200, 'warranty months not bounded');
        assert(SafeData.image(it.receiptImage) !== null, 'saved image is not an allowed data URL');
    });

    await test('SEC-T10', 'Saved subscriptions are cleaned and bounded', () => {
        State.editingSub = null;
        State.userScreen = 'add-sub';
        w.render();
        d.getElementById('sub-name').value = probe;
        d.getElementById('sub-amount').value = '99999999999';
        d.getElementById('sub-date').value = '2027-01-01';
        d.getElementById('sub-notes').value = probe;
        w.saveSubscriptionForm({ preventDefault() {} });
        const s = DB.data.subscriptions[0];
        assert(!/[<>"']/.test(s.serviceName + s.notes), 'HTML characters saved');
        assert(s.amount <= 10000000, 'amount not bounded');
    });

    await test('SEC-T11', 'Activity log entries are bounded and cleaned', () => {
        DB.logActivity('usr_demo_01', 'receipt_added', probe, 'y'.repeat(2000) + probe);
        const l = DB.data.activityLogs[0];
        assert(l.details.length <= 500 && l.label.length <= 200, 'log not bounded');
        assert(!/[<>]/.test(l.details + l.label), 'HTML brackets in log');
    });

    await test('SEC-T12', 'Uploads accept images only', () => {
        const before = State.userScreen;
        const input = { files: [new w.File(['hello'], 'a.html', { type: 'text/html' })], value: 'a.html' };
        w.handleReceiptFileUpload({ target: input });
        assert(State.userScreen === before, 'non-image file was processed');
        assert(input.value === '', 'file input not reset');
    });

    await test('SEC-T13', 'Receipt photos are kept under the database size limit', async () => {
        const c = d.createElement('canvas');
        c.width = 3000; c.height = 4000;
        const ctx = c.getContext('2d');
        const img = ctx.createImageData(3000, 4000);
        for (let i = 0; i < img.data.length; i++) img.data[i] = (Math.random() * 255) | 0;
        ctx.putImageData(img, 0, 0);
        const out = await w.compressImageDataUrl(c.toDataURL('image/png'));
        assert(out === null || out.length <= 850000, 'stored image too large: ' + (out && out.length));
        const bad = await w.compressImageDataUrl('data:text/plain,hello');
        assert(bad === null, 'unreadable file kept');
    });

    await test('SEC-T14', 'Image zoom refuses non-image URLs', () => {
        w.closeModal();
        w.openImageZoomModal('javascript:window.__pwned=1');
        assert(d.getElementById('modal-container').classList.contains('hidden'), 'modal opened for javascript: URL');
    });

    // ---------- Exports ----------
    await test('SEC-T15', 'CSV export neutralizes spreadsheet formulas', async () => {
        w.exportToCSV('t.csv', ['h'], [['=HYPERLINK("http://x")'], ['+1'], ['-2+3'], ['@SUM(1)'], [-5], ['normal']]);
        const text = await lastDownloadText();
        assert(text.includes(`"'=HYPERLINK`) && text.includes(`"'+1"`) && text.includes(`"'-2+3"`) && text.includes(`"'@SUM`), 'formula not neutralized');
        assert(text.includes('"-5"'), 'numbers changed');
    });

    await test('SEC-T16', 'Calendar file escapes text so it cannot add properties', async () => {
        w.downloadICSFile({ title: 'X\r\nATTACH:http://evil.example/a', description: 'a;b,c\nd', startDateStr: '2027-01-01', reminderDays: 7, filename: '../../x.ics' });
        const text = await lastDownloadText();
        assert(!/^ATTACH/m.test(text), 'injected ATTACH line');
        assert(text.includes('a\\;b\\,c\\nd'), 'description not escaped');
        w.downloadICSFile({ title: 'x', description: 'y', startDateStr: 'not-a-date' });
        assert(!(await lastDownloadText()).includes('not-a-date'), 'invalid date exported');
    });

    // ---------- Account deletion (store requirement) ----------
    await test('SEC-T17', 'Account deletion needs the typed confirmation', async () => {
        DB.mode = 'local';
        w.setCurrentUser('usr_demo_01');
        w.openDeleteAccountModal();
        d.getElementById('delete-account-confirm').value = 'כן';
        await w.deleteMyAccount({ preventDefault() {} });
        assert(State.currentUserId === 'usr_demo_01', 'deleted without confirmation');
        d.getElementById('delete-account-confirm').value = 'מחק';
        await w.deleteMyAccount({ preventDefault() {} });
        assert(State.currentUserId === null, 'not signed out after deletion');
    });

    // ---------- Page-level protections ----------
    await test('SEC-T18', 'Content Security Policy is present and restrictive', () => {
        const meta = d.querySelector('meta[http-equiv="Content-Security-Policy"]');
        assert(meta, 'no CSP');
        const csp = meta.content;
        ["object-src 'none'", "base-uri 'self'", "form-action 'self'", 'connect-src', 'frame-src'].forEach(t => assert(csp.includes(t), 'CSP missing ' + t));
        assert(!/\*\s*;|https:\s*;|\s\*\s/.test(csp), 'CSP has a bare wildcard source');
    });

    await test('SEC-T19', 'Third-party scripts are pinned and integrity-checked', async () => {
        // Check the page as shipped (scripts that Firebase adds later at runtime are not ours to pin)
        const html = await (await w.fetch(w.location.pathname + '?src=' + Date.now())).text();
        const shipped = new w.DOMParser().parseFromString(html, 'text/html');
        const ext = [...shipped.querySelectorAll('script[src]')].filter(s => /^https?:/.test(s.getAttribute('src')));
        assert(ext.length >= 6, 'expected external scripts');
        ext.forEach(s => {
            const src = s.getAttribute('src');
            assert(!/@latest|\/npm\/[a-z.-]+$/i.test(src), 'unpinned: ' + src);
            if (!src.startsWith('https://cdn.tailwindcss.com/')) {
                assert((s.getAttribute('integrity') || '').startsWith('sha384-'), 'no integrity: ' + src);
                assert(s.getAttribute('crossorigin') === 'anonymous', 'no crossorigin: ' + src);
            }
        });
    });

    await test('SEC-T21', 'Every shipped library actually loaded (integrity hashes match)', () => {
        assert(w.firebase && w.firebase.auth && w.firebase.firestore && w.firebase.appCheck, 'a Firebase library did not load');
        assert(w.lucide && w.Chart && w.Tesseract, 'a UI/OCR library did not load');
    });

    await test('SEC-T20', 'No probe executed during the whole run', () => {
        assert(!w.__pwned, 'window.__pwned was set');
    });

    w.URL.createObjectURL = realCreate;
    return results;
};

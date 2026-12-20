# רשימת בקרות אבטחה – ValiDate

**מצב:** אחרי התיקונים בסקירה הזו (2026-12-20).

**מקרא סטטוס:**
- **PASS** – נבדק ועבר.
- **FAIL** – נבדק ונכשל, או חסר בקרת חובה.
- **PARTIALLY IMPLEMENTED** – חלקי.
- **NOT TESTED** – מומש אבל לא נבדק בהרצה.
- **MANUAL VERIFICATION REQUIRED** – תלוי בהגדרה שלא נגישה לי (קונסולת Firebase / Google Cloud / GitHub).
- **NOT APPLICABLE** – לא רלוונטי לארכיטקטורה הזו.

**מקרא עדיפות:**
- **P0** – חובה לפני production.
- **P1** – גבוה.
- **P2** – בינוני.
- **P3** – תחזוקה.

**מקרא שיטת אימות:** ST = בדיקה סטטית (`static_checks.py`), BT = בדיקת דפדפן (`run.html`), ET = בדיקת אמולטור (לא הורצה), CR = סקירת קוד, CON = קונסולה.

**מספרי השורות** מתייחסים ל-`index.html` (IH) ול-`firestore.rules` (FR) בגרסה אחרי התיקון.

---

## 1. אימות זהות (Authentication)

| ID | בקרה | קובץ:שורה | צפוי | נצפה | אימות / ראיה | סטטוס | עדיפות | מאמץ | בדיקת רגרסיה |
|---|---|---|---|---|---|---|---|---|---|
| AUTH-01 | אימות דרך ספק מנוהל (Firebase Auth), בלי סיסמאות בקוד האפליקציה | IH:1122, IH:1703 | האפליקציה לא שומרת ולא מגבבת סיסמאות | נכון. רק `signInWithEmailAndPassword` ו-`signInWithPopup` | CR | PASS | – | – | – |
| AUTH-02 | אחסון סיסמאות (hash) | ספק | hash חזק בצד הספק | מנוהל ע"י Firebase. אין לאפליקציה גישה | תיעוד הספק, לא נבדק | NOT APPLICABLE | – | – | – |
| AUTH-03 | מדיניות סיסמה בהרשמה | IH:1947 | לפחות 8 תווים, אות+מספר, לא מכיל את המייל, לא סיסמה נפוצה | מומש (קודם: 6 תווים) | BT SEC-T08, ST-16 | PASS | P1 | S | SEC-T08 |
| AUTH-04 | מדיניות סיסמה בצד השרת (Firebase Password Policy) | CON | אכיפה בשרת: גם עקיפת הקליינט נחסמת | לא ידוע | CON → Authentication → Settings → Password policy | MANUAL VERIFICATION REQUIRED | P1 | S | – |
| AUTH-05 | אימות כתובת מייל | IH:1971, IH:4732 | מייל אימות בהרשמה + תזכורת | נשלח מייל ומוצגת הודעה בהגדרות. **לא נאכף** | ST-15, CR | PARTIALLY IMPLEMENTED | P2 | M | ST-15 |
| AUTH-06 | איפוס סיסמה | IH:1682 | דרך הספק, הודעה כללית | `sendPasswordResetEmail` | CR | PASS | – | – | – |
| AUTH-07 | הגנה מפני גילוי מיילים רשומים (Email enumeration protection) | CON | מופעל | לא ידוע. מופעל כברירת מחדל בפרויקטים חדשים | CON → Authentication → Settings → User actions | MANUAL VERIFICATION REQUIRED | P1 | S | – |
| AUTH-08 | אימות דו-שלבי (MFA) למשתמשים | – | זמין למשתמשים | לא קיים. דורש Identity Platform | CR | FAIL | P2 | L | – |
| AUTH-09 | הגנה מוגברת לחשבון המנהל | CON | התחברות המנהל עם Google (עם אימות דו-שלבי בחשבון Google) או MFA | החשבון נוצר עם מייל+סיסמה. סיסמה ראשונית נחשפה בעבר בצ'אט | CR | FAIL | P0 | S | – |
| AUTH-10 | תוקף session | ספק | ID token לשעה, רענון מנוהל | ברירת מחדל של Firebase (persistence = local) | CR | PASS | – | – | – |
| AUTH-11 | ביטול session / חסימה מיידית | FR:33 | חשבון מושעה מאבד גישה לנתונים מיד | חוקי Firestore בודקים `status == 'active'` בכל בקשה (`isActiveUser`). ביטול tokens עצמו דורש Admin SDK | ST SR-05; ET כתוב, לא הורץ | NOT TESTED | P0 | S | ET "suspended account" |
| AUTH-12 | יציאה מהחשבון מנקה נתוני ענן מהזיכרון | IH:1340 | אחרי התנתקות אין נתוני ענן בזיכרון או בדיסק | `DB.useLocal()`. נתוני ענן לא נשמרים ב-localStorage, ואין persistence ל-Firestore | CR | PASS | – | – | – |
| AUTH-13 | עוגיות מאובטחות | – | – | האפליקציה לא משתמשת בעוגיות. Firebase שומר tokens ב-IndexedDB | CR | NOT APPLICABLE | – | – | – |
| AUTH-14 | מחיקת חשבון בתוך האפליקציה | IH:4807 | המשתמש מוחק חשבון וכל הנתונים | הגדרות → "מחיקת החשבון וכל הנתונים", עם אישור בהקלדה | BT SEC-T17 (מצב הדגמה), ST-13 | PASS | P0 | M | SEC-T17 |
| AUTH-15 | מחיקת חשבון מול Firebase אמיתי | IH:4807 | מחיקת items/subs/logs/profile ואז מחיקת Auth | הקוד נבדק בסקירה. לא הורץ מול Firebase | ET "account deletion" (לא הורץ) | NOT TESTED | P0 | S | ET |
| AUTH-16 | אימות מחדש לפני פעולה רגישה | IH:4787 | סיסמה / חלון Google לפני מחיקת חשבון | `reauthenticateWithCredential` / `reauthenticateWithPopup` | ST-14, CR | PASS | P1 | S | ST-14 |
| AUTH-17 | הגבלת קצב התחברות | ספק | חסימה אחרי ניסיונות רבים | Firebase מחזיר `auth/too-many-requests`. אין הגבלה נוספת | CR | MANUAL VERIFICATION REQUIRED | P2 | – | – |
| AUTH-18 | הגדרת OAuth (Google) | CON | Authorized domains רק לדומיינים בשימוש | נוסף `atiasori.github.io`. `localhost` כנראה קיים כברירת מחדל | CON → Authentication → Settings → Authorized domains | MANUAL VERIFICATION REQUIRED | P1 | S | – |
| AUTH-19 | אימות מנהל | IH:1331, FR:27 | מנהל = מסמך ב-`admins/{uid}` שאי אפשר ליצור מהקליינט. מסכי המנהל נפתחים רק לחשבון ענן כזה | `isAdminSession()` + `allow write: if false` | BT SEC-T06, ST-12, SR-04 | PASS | P0 | – | SEC-T06 |
| AUTH-20 | חשבון שנמחק ע"י מנהל לא חוזר אוטומטית | IH:5492, FR:164 | התחברות מחדש נחסמת | נשאר מסמך "deleted" ריק. החוקים מונעים יצירה מחדש | ET (לא הורץ), CR | NOT TESTED | P1 | S | ET |

## 2. הרשאות ובידוד (Authorization & Tenant Isolation)

| ID | בקרה | קובץ:שורה | צפוי | נצפה | אימות / ראיה | סטטוס | עדיפות | מאמץ | בדיקת רגרסיה |
|---|---|---|---|---|---|---|---|---|---|
| AZ-01 | הרשאות בצד השרת (חוקי Firestore) | FR | כל קריאה/כתיבה נבדקת בשרת | קיים בריפו | ST SR-01..14 | PASS | P0 | – | static_checks |
| AZ-02 | החוקים החדשים מפורסמים ב-production | CON | הגרסה בריפו = הגרסה בקונסולה | **לא פורסמו עדיין** | CON → Firestore → Rules | MANUAL VERIFICATION REQUIRED | P0 | S | – |
| AZ-03 | בידוד בין משתמשים (tenant isolation) | FR:187-208 | משתמש רואה ומשנה רק `userId == uid` | `ownsExisting/ownsIncoming` + `isActiveUser` | ST SR-05; ET "tenant isolation" לא הורץ | NOT TESTED | P0 | S | ET |
| AZ-04 | מניעת העברת בעלות | FR:192, FR:203 | אי אפשר לשנות `userId` בעדכון | `request.resource.data.userId == resource.data.userId` | ST SR-07 | PASS | P1 | – | SR-07 |
| AZ-05 | מניעת הסלמת הרשאות בפרופיל | FR:164-184 | אי אפשר לשנות role/status/email/createdAt | עדכון עצמי מוגבל ל-6 שדות. ביצירה: role=user, status=active, email=token | ST SR-08..10; ET לא הורץ | PASS | P0 | – | SR-08..10 |
| AZ-06 | Default deny | FR | כל נתיב שלא מוגדר חסום | אין `{document=**}` ואין `if true` | ST SR-02, SR-03 | PASS | P0 | – | SR-02/03 |
| AZ-07 | RBAC – מנהל | FR:27 | הרשאות מנהל רק עם `admins/{uid}` | נכון. השדה `role` לבדו לא נותן כלום | BT SEC-T06 | PASS | P0 | – | SEC-T06 |
| AZ-08 | מנהל לא פועל על חשבונות מנהל | IH:5454, IH:5492 | אין השעיה או מחיקה של מנהל מהממשק | נחסם | BT SEC-T07 | PASS | P2 | – | SEC-T07 |
| AZ-09 | יומן פעילות – מניעת זיוף פעולות מנהל | FR:210 | משתמש לא כותב `user_suspended/activated/deleted`, ואין עדכון | `isAdminLogType`, `allow update: if false` | ST SR-11 | PASS | P1 | – | SR-11 |
| AZ-10 | קריאת הגדרות מערכת | FR:220 | רק משתמשים מחוברים קוראים; רק מנהל כותב מפתחות ידועים | נכון | ST SR-14 | PASS | P2 | – | SR-14 |
| AZ-11 | מגבלת "עד 10 פריטים" בתוכנית החינמית | IH:2103 | מגבלה שמוצגת למשתמש נאכפת בשרת | **לא נאכפת בשום מקום** (רק טקסט) | CR | FAIL | P2 | M | – |
| AZ-12 | מכסת כתיבה למשתמש / anti-abuse | – | הגבלת קצב או מכסה | אין. App Check מוכן בקוד (`APP_CHECK_SITE_KEY`) אבל כבוי | CR | PARTIALLY IMPLEMENTED | P1 | M | – |
| AZ-13 | חשבון שירות / הרשאות IAM | CON | מינימום משתמשים עם Owner/Editor בפרויקט | לא ידוע | CON → IAM | MANUAL VERIFICATION REQUIRED | P2 | S | – |

## 3. מסד נתונים

| ID | בקרה | קובץ:שורה | צפוי | נצפה | אימות / ראיה | סטטוס | עדיפות | מאמץ | בדיקת רגרסיה |
|---|---|---|---|---|---|---|---|---|---|
| DB-01 | שאילתות עם פרמטרים | – | – | Firestore SDK, אין שאילתות טקסט | CR | NOT APPLICABLE | – | – | – |
| DB-02 | ולידציית סכימה בשרת | FR:47-155 | מפתחות מותרים, טיפוסים, אורכים, תאריכים, בלי `<>` | `validItem/validSubscription/validProfile/validLog` | ST SR-06, SR-12, SR-13 | PASS | P0 | – | SR-06/12/13 |
| DB-03 | ניקוי נתונים בקריאה מהענן (שכבה שנייה) | IH:411, IH:1132-1190 | נתוני ענן לא אמינים מנוקים לפני הצגה | `SafeData` על כל מסמך | BT SEC-T01..05, ST-11 | PASS | P0 | – | SEC-T01..05 |
| DB-04 | מגבלת גודל מסמך / תמונה | FR:75, IH:3757 | עד ~900KB לתמונה. הקליינט מקטין עד שמתאים | נכון | BT SEC-T13, SR-13 | PASS | P1 | – | SEC-T13 |
| DB-05 | הצפנה במנוחה ובמעבר | ספק | ברירת מחדל של Google Cloud + TLS | לפי תיעוד הספק. לא ניתן להגדרה | תיעוד | MANUAL VERIFICATION REQUIRED | P3 | – | – |
| DB-06 | גיבויים ושחזור | CON | גיבוי יומי + נוהל שחזור | לא מוגדר. גיבוי מתוזמן ו-PITR דורשים תוכנית Blaze | CON | MANUAL VERIFICATION REQUIRED | P1 | M | – |
| DB-07 | מדיניות שמירת נתונים | – | למשל: מחיקת יומן פעילות ישן מ-12 חודשים | אין. היומן גדל ללא הגבלה | CR | FAIL | P2 | M | – |
| DB-08 | מחיקת נתונים | IH:4807, IH:5492 | מחיקה עצמית + מחיקה ע"י מנהל (כולל יומן) | מומש | BT SEC-T17, CR | PASS | P0 | – | SEC-T17 |
| DB-09 | יומן ביקורת (audit) | IH:1006 | פעולות מנהל ומשתמש מתועדות | יומן אפליקטיבי. Cloud Audit Logs לא מוגדרים | CR | PARTIALLY IMPLEMENTED | P2 | M | – |
| DB-10 | הפרדת פיתוח ו-production | – | פרויקט Firebase נפרד או אמולטור לפיתוח | פרויקט אחד לכל הסביבות | CR | PARTIALLY IMPLEMENTED | P1 | M | – |
| DB-11 | Migrations | – | – | אין סכימה מנוהלת (NoSQL). החוקים הם הסכימה | CR | NOT APPLICABLE | – | – | – |
| DB-12 | Supabase / RLS | – | – | לא בשימוש | – | NOT APPLICABLE | – | – | – |

## 4. API

| ID | בקרה | קובץ:שורה | צפוי | נצפה | אימות / ראיה | סטטוס | עדיפות | מאמץ | בדיקת רגרסיה |
|---|---|---|---|---|---|---|---|---|---|
| API-01 | Authentication middleware | FR | כל בקשה דורשת `request.auth` | נכון (חוץ מ-default deny) | ST | PASS | P0 | – | static_checks |
| API-02 | ולידציית בקשה | FR | ראה DB-02 | – | ST | PASS | P0 | – | – |
| API-03 | ולידציית תגובה | IH:411 | ראה DB-03 | – | BT | PASS | P1 | – | – |
| API-04 | הגבלת גודל בקשה | FR | אורכים + 900KB | נכון | ST | PASS | P1 | – | – |
| API-05 | Rate limiting / App Check | IH:956 | App Check במצב Enforce | הקוד מוכן. המפתח ריק | CR | PARTIALLY IMPLEMENTED | P1 | S | – |
| API-06 | Pagination | IH:1162-1167 | מסך המנהל טוען כמות מוגבלת | המנהל טוען את **כל** האוספים. בעיית עלות וביצועים בקנה מידה | CR | PARTIALLY IMPLEMENTED | P2 | M | – |
| API-07 | טיפול בשגיאות | IH:1248 | הודעות כלליות, בלי פרטים פנימיים | מיפוי קודי שגיאה לעברית | CR | PASS | – | – | – |
| API-08 | CORS / CSRF | – | – | אין עוגיות. ה-SDK שולח bearer token | CR | NOT APPLICABLE | – | – | – |
| API-09 | Webhooks / Idempotency / Versioning | – | – | אין | – | NOT APPLICABLE | – | – | – |

## 5. סודות

| ID | בקרה | קובץ:שורה | צפוי | נצפה | אימות / ראיה | סטטוס | עדיפות | מאמץ | בדיקת רגרסיה |
|---|---|---|---|---|---|---|---|---|---|
| SEC-01 | תצורת Firebase בקליינט | IH:943 | רק ערכים ציבוריים (apiKey, projectId...) | נכון. מפתח web של Firebase אינו סוד | CR | PASS | – | – | – |
| SEC-02 | הגבלת מפתח ה-API | CON | API key מוגבל ל-HTTP referrers ול-APIs הדרושים | לא ידוע | CON → Google Cloud → Credentials | MANUAL VERIFICATION REQUIRED | P1 | S | – |
| SEC-03 | אין סודות בריפו ובהיסטוריה | git | 0 התאמות | 0 התאמות לכל הדפוסים (מוצגות ספירות בלבד) | ST SH-03 + סריקת `git log -p` | PASS | P0 | – | SH-03 |
| SEC-04 | `.gitignore` | `.gitignore` | מתעלם מ-.env, מפתחות, service accounts | נוסף | ST SH-01 | PASS | P2 | – | SH-01 |
| SEC-05 | מפתחות שרת (Admin SDK, Service Account) | – | – | אין בפרויקט | ST-19 | NOT APPLICABLE | – | – | – |
| SEC-06 | החלפת סיסמת המנהל | CON | סיסמה חדשה וחזקה | הסיסמה הראשונית נכתבה בעבר בצ'אט | – | MANUAL VERIFICATION REQUIRED | P0 | S | – |
| SEC-07 | פרטיות בהיסטוריית git | git | מייל noreply | 4 commits ישנים עם מייל אוניברסיטאי. לא שכתבתי היסטוריה | CR | PARTIALLY IMPLEMENTED | P3 | – | – |

## 6. Frontend

| ID | בקרה | קובץ:שורה | צפוי | נצפה | אימות / ראיה | סטטוס | עדיפות | מאמץ | בדיקת רגרסיה |
|---|---|---|---|---|---|---|---|---|---|
| FE-01 | מניעת XSS (output encoding) | IH:411 | נתונים עוינים מוצגים כטקסט בכל המסכים | תוקן. בקרת ביקורת על הקוד הישן: 4 אלמנטים הוזרקו והקוד רץ | BT SEC-T05 | PASS | P0 | – | SEC-T05 |
| FE-02 | Content Security Policy | IH:15 | CSP מגביל מקורות | קיים (meta). עדיין `'unsafe-inline'`/`'unsafe-eval'` בגלל `onclick` מוטמעים ו-Tesseract | ST-01..03, BT SEC-T18 | PARTIALLY IMPLEMENTED | P2 | L | SEC-T18 |
| FE-03 | כותרות HTTP (HSTS, nosniff, frame-ancestors) | – | כותרות אבטחה בשרת | GitHub Pages לא מאפשר כותרות מותאמות | CR | PARTIALLY IMPLEMENTED | P2 | M | – |
| FE-04 | הגנה מ-clickjacking | IH:19 | לא ניתן להטמיע באתר זר | frame-busting ב-JS (meta CSP לא תומך ב-frame-ancestors) | ST-10 | PARTIALLY IMPLEMENTED | P2 | – | ST-10 |
| FE-05 | נעילת גרסאות + SRI לסקריפטים | IH:36-50 | גרסה מדויקת + `integrity` | 7/8 עם SRI. Tailwind נעול לגרסה אבל בלי SRI (השרת שלו לא מאפשר CORS) | ST-05/06, BT SEC-T19/T21 | PARTIALLY IMPLEMENTED | P2 | M | SEC-T19/21 |
| FE-06 | אחסון בדפדפן | IH:1340 | אין נתוני ענן ב-localStorage | רק נתוני הדגמה + מזהה session | CR | PASS | – | – | – |
| FE-07 | ולידציית קלט בקליינט | IH:4290+ | אורכים, טיפוסים, תאריכים | `cleanField`, `SafeData.num/date`, `maxlength` | BT SEC-T09..11 | PASS | P1 | – | SEC-T09..11 |
| FE-08 | הזרקת נוסחאות ב-CSV | IH:1481 | תאים שמתחילים ב-`= + - @` מנוטרלים | נכון | BT SEC-T15 | PASS | P2 | – | SEC-T15 |
| FE-09 | הברחת קובץ יומן (ICS) | IH:1432 | שבירת שורה לא מוסיפה שדות | נכון | BT SEC-T16 | PASS | P3 | – | SEC-T16 |
| FE-10 | העלאת קבצים | IH:2577 | רק תמונות, עד 25MB. נשמרת תמונה מקודדת מחדש כ-JPEG | נכון | BT SEC-T12, SEC-T13 | PASS | P1 | – | SEC-T12/13 |
| FE-11 | קישורי תמונה בטוחים | IH (item detail) | רק `data:image/...` | `SafeData.image` + `openImageZoomModal` מסנן | BT SEC-T03, SEC-T14 | PASS | P1 | – | SEC-T14 |
| FE-12 | Debug / source maps | – | אין debug בפרודקשן | אין build ואין `console.log` (0) | CR | PASS | – | – | – |
| FE-13 | בקשות לצד שלישי (פרטיות) | IH:132 | מינימום | Unsplash ו-Google Fonts רואים IP | CR | PARTIALLY IMPLEMENTED | P3 | S | – |
| FE-14 | Tailwind Play CDN בפרודקשן | IH:36 | CSS בנוי מראש | Play CDN (גם ההודעה בקונסולה מזהירה) | CR | FAIL | P2 | M | – |

## 7. תשלומים ומנויים בתשלום

| ID | בקרה | סטטוס | הערה |
|---|---|---|---|
| PAY-01 | כל בקרות התשלומים (מחירים בשרת, webhooks, entitlement, refund, trial) | NOT APPLICABLE | אין ספק תשלומים. "מנויים" באפליקציה הם רשומות של המשתמש על מנויים חיצוניים, לא חיוב |

## 8. קבצים ואחסון

| ID | בקרה | קובץ:שורה | צפוי | נצפה | אימות / ראיה | סטטוס | עדיפות | מאמץ | בדיקת רגרסיה |
|---|---|---|---|---|---|---|---|---|---|
| FS-01 | הרשאות לתמונות | FR:187 | רק הבעלים והמנהל | התמונה בתוך מסמך ה-item, ולכן אותן הרשאות | ST | PASS | P0 | – | – |
| FS-02 | Storage bucket / Signed URLs | – | – | לא בשימוש | – | NOT APPLICABLE | – | – | – |
| FS-03 | סריקת נוזקות | – | – | התמונה מקודדת מחדש ב-canvas ל-JPEG, כך שאין שמירה של קובץ מקורי | CR | NOT APPLICABLE | – | – | – |
| FS-04 | מכסת אחסון למשתמש | – | מגבלה | אין | CR | PARTIALLY IMPLEMENTED | P2 | M | – |

## 9. AI / LLM

| ID | בקרה | סטטוס | הערה |
|---|---|---|---|
| AI-01 | כל בקרות ה-LLM | NOT APPLICABLE | אין שימוש במודל שפה. זיהוי הטקסט (Tesseract) רץ במכשיר. פלט ה-OCR מטופל כקלט לא אמין: מנוקה ומוצג כטקסט |

## 10. שרשרת אספקה

| ID | בקרה | קובץ:שורה | צפוי | נצפה | אימות / ראיה | סטטוס | עדיפות | מאמץ | בדיקת רגרסיה |
|---|---|---|---|---|---|---|---|---|---|
| SC-01 | מלאי תלויות | SECURITY_REPORT §2 | רשימה מלאה | תועד | CR | PASS | – | – | – |
| SC-02 | Lockfile | – | – | אין package manager. הגרסאות נעולות ב-URL | ST-05 | NOT APPLICABLE | – | – | – |
| SC-03 | עדכוני תלויות אוטומטיים | – | Dependabot או בדיקה חודשית | אין | – | FAIL | P3 | S | – |
| SC-04 | הגנת branch ו-code review | CON | PR + review ל-main | push ישיר ל-main מתפרסם מיד | GitHub → Settings → Branches | MANUAL VERIFICATION REQUIRED | P2 | S | – |
| SC-05 | CI שמריץ בדיקות אבטחה | – | GitHub Action שמריץ `static_checks.py` | אין | – | PARTIALLY IMPLEMENTED | P2 | S | – |
| SC-06 | SBOM | – | – | אין (קובץ אחד, 8 ספריות CDN מתועדות) | – | PARTIALLY IMPLEMENTED | P3 | S | – |

## 11. תשתית ופריסה

| ID | בקרה | צפוי | נצפה | אימות | סטטוס | עדיפות | מאמץ |
|---|---|---|---|---|---|---|---|
| INF-01 | HTTPS | Enforce HTTPS מופעל | GitHub Pages משתמש ב-HTTPS. ההגדרה לא נבדקה | GitHub → Settings → Pages | MANUAL VERIFICATION REQUIRED | P1 | S |
| INF-02 | Rollback | חזרה לגרסה קודמת | `git revert` + publish לחוקים הקודמים (מתועד) | CR | PASS | – | – |
| INF-03 | ניטור והתראות | התראת תקציב + שימוש | אין | CON | MANUAL VERIFICATION REQUIRED | P1 | S |
| INF-04 | DR | נוהל שחזור | ראה DB-06 | – | MANUAL VERIFICATION REQUIRED | P1 | M |
| INF-05 | Containers / non-root / resource limits | – | אין שרת | – | NOT APPLICABLE | – | – |

## 12. לוגים ותגובה לאירועים

| ID | בקרה | צפוי | נצפה | סטטוס | עדיפות | מאמץ |
|---|---|---|---|---|---|---|
| LOG-01 | תיעוד אירועי התחברות | התחברות והרשמה מתועדות | ביומן האפליקציה (נכתב ע"י הקליינט) | PARTIALLY IMPLEMENTED | P2 | M |
| LOG-02 | תיעוד פעולות מנהל | השעיה/הפעלה/מחיקה | מתועד. המשתמש לא יכול למחוק או לזייף | PASS | – | – |
| LOG-03 | הסתרת מידע רגיש בלוגים | בלי סיסמאות או tokens | אין. מייל מופיע ברשומת הרשמה, ונמחק במחיקת החשבון | PASS | – | – |
| LOG-04 | ניטור שגיאות | כלי ניטור | אין | FAIL | P2 | M |
| LOG-05 | נוהל תגובה לאירוע | מסמך | נכתב ב-MANUAL_VERIFICATION.md §6 | PARTIALLY IMPLEMENTED | P2 | – |

## 13. פרטיות

| ID | בקרה | צפוי | נצפה | סטטוס | עדיפות | מאמץ |
|---|---|---|---|---|---|---|
| PRV-01 | מלאי מידע אישי | מתועד | SECURITY_REPORT §2 | PASS | – | – |
| PRV-02 | מדיניות פרטיות + תנאי שימוש | קישור באפליקציה ובחנות | **אין** | FAIL | P0 | M |
| PRV-03 | ייצוא מידע | המשתמש מייצא את כל המידע שלו | CSV של קבלות **ומנויים** (קודם רק קבלות) | PASS | – | – |
| PRV-04 | מחיקה | ראה AUTH-14 | – | PASS | – | – |
| PRV-05 | אנליטיקס ועוגיות | אין מעקב בלי הסכמה | אין Analytics SDK ואין עוגיות | PASS | – | – |
| PRV-06 | שיתוף עם צד שלישי | מתועד במדיניות | Google (Firebase), CDNs, Unsplash. יש לפרט במדיניות | MANUAL VERIFICATION REQUIRED | P1 | S |
| PRV-07 | גישת מנהל לתמונות קבלות | מוצהר במדיניות, מינימלי | המנהל יכול לראות את כל הקבלות. לשקול הגבלה | PARTIALLY IMPLEMENTED | P1 | M |

## 14. איכות קוד שנוצר עם AI

| ID | בקרה | נצפה | סטטוס | עדיפות |
|---|---|---|---|---|
| AIQ-01 | התחברות מדומה (mock auth) | מצב "התנסות ללא הרשמה" עם משתמשי דמה: מקומי בלבד ולא נוגע בענן. דאשבורד המנהל של הדמה נחסם | PASS | P3 |
| AIQ-02 | TODO / FIXME / HACK | 0 מופעים | PASS | – |
| AIQ-03 | הגדרות פיתוח זמניות בפרודקשן | Tailwind Play CDN. התווית "גרסת הדגמה" במסך הפתיחה | FAIL | P2 |
| AIQ-04 | לוגיקת הרשאות כפולה | UI + חוקים. החוקים קובעים | PASS | – |
| AIQ-05 | בדיקות אוטומטיות | נוספו 3 חבילות (83 בדיקות שהורצו + 16 מקרי אמולטור שלא הורצו) | PARTIALLY IMPLEMENTED | P1 |
| AIQ-06 | תחזוקתיות | קובץ אחד של 6,100 שורות, `onclick` מוטמעים | PARTIALLY IMPLEMENTED | P3 |

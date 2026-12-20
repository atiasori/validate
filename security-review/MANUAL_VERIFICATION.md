# אימות ידני – ValiDate

כל הבדיקות כאן נעשות על ידך בקונסולות, עם **חשבון בדיקה**: לא עם חשבון של משתמש אמיתי.

---

## §1. פרסום חוקי Firestore ובדיקת עשן (P0)

**פרסום החוקים:**
1. Firebase Console → פרויקט `validate-8f341` → Firestore Database → **Rules**.
2. להעתיק את כל התוכן של `firestore.rules` מהריפו ולהדביק.
3. **Publish**.

**בדיקת עשן, באתר החי:**
1. חלון גלישה בסתר → הרשמה עם מייל בדיקה חדש.
   - צפוי: נכנסים לארכיון בלי שגיאה.
2. הוספת קבלה (גם עם צילום) ומנוי, עריכה ומחיקה.
   - צפוי: אין הודעה "אין הרשאה לשמור את השינוי בענן".
3. התחברות כמנהל.
   - צפוי: הדאשבורד מציג את המשתמש החדש ואת הקבלה שלו.
4. השעיית חשבון הבדיקה מהדאשבורד, ואז ניסיון להתחבר אליו.
   - צפוי: "חשבון זה הושעה".
5. החזרה לפעילות.
   - צפוי: הכניסה עובדת שוב.

**Rules Playground (אופציונלי):** באותו מסך, להריץ:

| בקשה | צפוי |
|---|---|
| `get /items/<id של משתמש אחר>` כמשתמש רגיל | Denied |
| `update /users/<uid שלי>` עם `role: 'admin'` | Denied |
| `create /items/x` עם `productName: '<b>'` | Denied |

**אם משהו לגיטימי נחסם:** לחזור לגרסת החוקים הקודמת (לשונית ההיסטוריה) ולשלוח לי את ההודעה.

## §2. חשבון המנהל (P0)

1. **החלפת סיסמה:** Firebase Console → Authentication → המשתמש של המנהל → Reset password. או מהאפליקציה: "שכחתי סיסמה".
2. **מומלץ:** לוודא שאימות דו-שלבי מופעל בחשבון Google שלך (myaccount.google.com → Security), ולהתחבר כמנהל עם "המשך עם Google". זה אותו מייל ואותו uid.
3. **לוודא שיש רק מנהל אחד:** Firestore → `admins` צריך להכיל מסמך אחד בלבד.

## §3. מחיקת חשבון (P0)

**מחיקה של חשבון עם מייל וסיסמה:**
1. חשבון בדיקה → הגדרות → "מחיקת החשבון וכל הנתונים" → סיסמה + "מחק".
2. צפוי בקונסולה:
   - אין `users/<uid>`.
   - אין items ו-subscriptions עם ה-uid הזה.
   - Authentication: המשתמש נעלם.

**מחיקה של חשבון Google:** אותו דבר, עם חשבון בדיקה של Google. ייפתח חלון אימות.

**מחיקה ע"י מנהל:**
1. מחיקת משתמש בדיקה מהדאשבורד.
   - צפוי: נשאר `users/<uid>` עם `status: deleted` ושדות ריקים.
2. ניסיון להתחבר עם החשבון הזה.
   - צפוי: "החשבון הזה נמחק".
3. למחוק את המשתמש גם ב-Authentication.
   - האפליקציה לא יכולה למחוק חשבון התחברות של אדם אחר בלי שרת.

## §4. הגדרות קונסולה

| בקרה | איפה | מה לבדוק / להגדיר |
|---|---|---|
| AUTH-04 Password policy | Authentication → Settings → Password policy | מינימום 8 תווים + ספרה, ואז Enforce. לא לדרוש "אות לועזית קטנה", כי האפליקציה מאפשרת סיסמה עם אותיות בעברית |
| AUTH-07 Email enumeration | Authentication → Settings → User actions | Email enumeration protection: **מופעל** |
| AUTH-18 Authorized domains | Authentication → Settings → Authorized domains | רק `validate-8f341.firebaseapp.com`, `atiasori.github.io`, ו-`localhost` אם צריך לפיתוח |
| AUTH-17 Sign-in providers | Authentication → Sign-in method | רק Email/Password ו-Google מופעלים. לכבות כל מה שלא בשימוש |
| SEC-02 API key | console.cloud.google.com → APIs & Services → Credentials → Browser key | Application restrictions: HTTP referrers (`https://atiasori.github.io/*`). API restrictions: Identity Toolkit, Token Service, Cloud Firestore, Firebase Installations, App Check |
| API-05 App Check | Firebase → App Check | רישום Web app עם reCAPTCHA v3 → site key → `APP_CHECK_SITE_KEY` → שבוע ניטור → Enforce ל-Firestore ול-Authentication |
| INF-03 Budget | console.cloud.google.com → Billing → Budgets & alerts | תקציב + התראה במייל ב-50%/90%/100%. ב-Spark אין חיוב, אבל אם עוברים ל-Blaze זו חובה |
| DB-06 Backups | Firestore → Disaster recovery | Blaze: Scheduled backups יומי, שמירה 7 ימים. Spark: ייצוא ידני (`gcloud firestore export`) לפני כל שינוי גדול |
| AZ-13 IAM | console.cloud.google.com → IAM | רק החשבון שלך כ-Owner |
| INF-01 HTTPS | GitHub → repo → Settings → Pages | "Enforce HTTPS" מסומן |
| SC-04 Branch protection | GitHub → Settings → Branches | כלל על `main` (לפחות: חסימת force push) |

## §5. בדיקה על מכשירים

- **iPhone (Safari) והאתר החי:** סריקת קבלה. מוודא ש-Tesseract עובד תחת ה-CSP. ב-Chromium זה נבדק ועבד, Safari לא נבדק.
- **Android (Chrome):** אותו דבר.
- **התחברות עם Google בשני המכשירים:** מוודא ש-CSP לא חוסם את חלון Google.

## §6. נוהל תגובה לאירוע אבטחה

1. **עצירה:**
   - בכתיבה חשודה: Firestore → Rules → לפרסם זמנית `allow read, write: if false;` (האפליקציה תפסיק לעבוד לכולם).
   - בחשבון חשוד: Authentication → Disable user. ובאפליקציה: השעיה.
2. **ראיות:**
   - יומן הפעילות במסך המנהל.
   - Firestore Usage.
   - Authentication → Users: מיון לפי Created / Signed in.
3. **סיבוב סודות:**
   - סיסמת מנהל.
   - אם API key נוצל לרעה: Credentials → Regenerate key, ועדכון `FIREBASE_CONFIG`.
   - GitHub tokens.
4. **תיקון ופרסום:** חוקים מתוקנים + push. ואז הרצה מחדש של `tests/security`.
5. **הודעה:** אם נחשף מידע אישי, לבדוק חובת דיווח לרשות להגנת הפרטיות ולמשתמשים. זה דורש ייעוץ משפטי.

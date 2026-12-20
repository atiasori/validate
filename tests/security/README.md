# בדיקות אבטחה – ValiDate

שלוש חבילות בדיקה. אף אחת מהן לא מתחברת לפרויקט Firebase האמיתי ולא משנה נתונים בו.

| חבילה | מה היא בודקת | איך מריצים |
|---|---|---|
| `static_checks.py` | CSP, גרסאות נעולות + SRI לספריות, שכבת הניקוי, מחיקת חשבון, חוקי Firestore, סודות ב-git | `python3 tests/security/static_checks.py` (משורש הריפו) |
| `run.html` + `app-security.test.js` | הזרקת קוד (XSS) בכל מסכי המנהל והמשתמש, הרשאות מנהל, ולידציה של קלט, ייצוא CSV/יומן, העלאת קבצים, מחיקת חשבון | `python3 -m http.server 8765 --bind 127.0.0.1` ואז לפתוח `http://127.0.0.1:8765/tests/security/run.html` |
| `rules/firestore.rules.test.mjs` | חוקי Firestore: בידוד בין משתמשים, הסלמת הרשאות, חשבון מושעה, ולידציה, יומן פעילות, מנהל | דורש Node.js 18+, Java 11+: `cd tests/security/rules && npm install && npx firebase emulators:exec --only firestore --project demo-validate "npm test"` |

הבדיקות בדפדפן רצות במצב הדגמה מקומי בלבד: `Cloud.push` מוחלף בפונקציה ריקה, וקבצים שהאפליקציה "מורידה" נלכדים בזיכרון.
מחרוזות ה-XSS בבדיקות רק מסמנות דגל (`window.__pwned`) ואינן מזיקות.

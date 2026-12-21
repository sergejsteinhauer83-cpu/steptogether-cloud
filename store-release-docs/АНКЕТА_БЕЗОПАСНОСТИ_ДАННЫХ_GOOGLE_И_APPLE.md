# Готовые ответы для анкет безопасности и модерации (Google Play Data Safety + Apple App Privacy)

Эта шпаргалка сэкономит тебе часы времени: здесь уже выверены точные ответы под архитектуру StepTogether, чтобы пройти модерацию с первого раза.

---

## 1. Обязательные публичные ссылки (вставляются в обоих магазинах)
- **Политика конфиденциальности (Privacy Policy / Datenschutzerklärung):**  
  `https://steptogether.onrender.com/privacy`
- **Условия использования (Terms of Use / EULA / AGB):**  
  `https://steptogether.onrender.com/terms`
- **Поддержка и юридические данные (Support URL / Impressum):**  
  `https://steptogether.onrender.com/impressum`
- **Публичная ссылка на удаление аккаунта и данных (Google Play Account Deletion URL):**  
  `https://steptogether.onrender.com/delete-account`

---

## 2. Анкета Google Play — «Безопасность данных» (`Data Safety`)

1. **Собирает или передаёт ли приложение пользовательские данные?** → **Да (`Ja`)**
2. **Шифруются ли все пользовательские данные при передаче (HTTPS/TLS)?** → **Да (`Ja`)** *(причём и на сервере сообщения и медиа дополнительно шифруются `AES-256-GCM`)*
3. **Предоставляете ли вы пользователям способ запросить удаление аккаунта и данных?** → **Да (`Ja`)**  
   - URL удаления аккаунта: `https://steptogether.onrender.com/delete-account` *(плюс кнопка прямо внутри приложения: `Настройки → Безопасность → Удалить мой аккаунт и данные`)*
4. **Передаются ли данные третьим лицам / продаются ли для рекламного трекинга?** → **Нет (`Nein`)** *(данные используются строго для работы самого приложения `App-Funktionalität`)*

### Какие категории данных отметить галочками (`Только Сбор / Erhoben`, `НЕ передаются третьим лицам`, цель — `App-Funktionalität & Kontoverwaltung`):
- **Личная информация (`Personenbezogene Daten`):**
  - Имя и фамилия (`Name`) — Обязательно (для отображения участников группы)
  - Адрес эл. почты (`E-Mail-Adresse`) — Обязательно для взрослых аккаунтов (вход и сброс пароля; детям email не нужен)
  - Номер телефона (`Telefonnummer`) — Обязательно для родителей (экстренная связь тренера с родителем)
  - Дата рождения (в категории прочих личных данных) — Для проверки возраста (`< 16` только через родителя, `18+` для взрослых ролей)
- **Сообщения (`Nachrichten` → `Andere In-App-Nachrichten`):**
  - Сообщения и опросы внутри закрытых групповых чатов (шифруются `AES-256-GCM`, цель: `App-Funktionalität`)
- **Фото и видео (`Fotos und Videos`):**
  - Необязательно (загружаются пользователем по желанию: аватарка профиля или фото/видео тренировки в чат; файлы чата автоматически очищаются через 30 дней)
- **Аудиофайлы (`Audiodateien`):**
  - Необязательно (голосовые сообщения и музыка для постановок в чате)
- **Файлы и документы (`Dateien und Dokumente`):**
  - Необязательно (PDF-документы в чате группы)

---

## 3. Возрастной рейтинг (`Altersfreigabe` / `USK` / `IARC`) и Целевая аудитория
- **Целевая аудитория в Google Play (`Zielgruppe und Inhalte`):** выбирай **от 13–15, 16–17 и 18+** (или семейная аудитория с родительской регистрацией: дети младше 16 лет НЕ могут зарегистрироваться сами — их подключает строго взрослый родитель `18+` со своего аккаунта, реклама у всех пользователей младше 18 лет отключена на `100%`).
- **Насилие, азартные игры, контент для взрослых, обмен геолокацией:** везде **Нет (`Nein`)**.
- **Обмен пользовательскими сообщениями (UGC):** **Да (`Ja`)** — в закрытых группах по приглашению, при этом в приложении встроены:
  1) автоматический фильтр запрещённых слов на 31 языке (`profanity-filter`);
  2) кнопка **«🚩 Пожаловаться»** на любое сообщение с мгновенным скрытием;
  3) кнопка **«🚫 Заблокировать собеседника»**.

---

## 4. Заметка для модератора Apple App Store (`App Review Notes`)

Скопируй этот текст в поле **Notes for Review** в App Store Connect, чтобы проверяющий Apple за 2 минуты зашёл в готовую группу и одобрил приложение с первого раза:

```text
StepTogether is a private group scheduling & communication app for dance studios and sports clubs.

DEMO ACCOUNTS FOR APP REVIEW:
1) Parent Account (Adult 18+, shows family schedule, children permissions, encrypted group chat, moderation report/block buttons, and optional 1-year Ad-Free subscription):
   - Sign in URL / App screen: Choose "Sign in"
   - Email: elena@test.de
   - Password: 123456

2) Coach Account (Group coordinator view, attendance & schedule):
   - Email: coach@test.de
   - Password: 123456

UGC & CHILD SAFETY COMPLIANCE (Guideline 1.2):
- Users accept Terms of Use (AGB) & Community Rules.
- Built-in automatic profanity word filter blocks offensive messages across all 31 languages prior to delivery.
- Long-pressing any message or opening the chat gear (⚙) provides instant "Report" (hides content immediately and queues for 24h owner moderation) and "Block User".
- Self-service Account Deletion is available directly inside Settings -> Security -> "Delete my account & data".
- Minors under 18 see 0% advertising.
```

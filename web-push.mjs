import {
  createCipheriv,
  createECDH,
  createPrivateKey,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  sign
} from 'node:crypto';
import { isIP } from 'node:net';
import { normalizeAppLang, CHAT_TRANSLATION_ENABLED, translateText } from './translate.mjs';

const DEFAULT_SUBJECT = 'mailto:admin@steptogether.app';
const DEDUP_RETENTION_MS = 14 * 24 * 60 * 60 * 1000;

const PUSH_COPY = {
  ru: {
    newEvent: 'Новое занятие', newSeries: 'Новое регулярное расписание', updatedEvent: 'Занятие изменено',
    cancelledEvent: 'Занятие отменено', restoredEvent: 'Занятие восстановлено', reminderSoon: 'Скоро занятие',
    paidConfirmed: 'Оплата подтверждена', payClaimed: 'Отмечена оплата в PayPal', payRejected: 'Перевод пока не поступил в PayPal',
    newPayment: 'Новое напоминание об оплате', attPresent: 'На занятии', attAbsent: 'Не на занятии',
    absenceReported: 'Пропуск занятия', absenceCleared: 'Будет на занятии', newNotice: 'Новое объявление',
    newMessage: 'Новое сообщение', newMedia: 'Новый материал в медиатеке', testTitle: 'StepTogether', testBody: 'Фоновые уведомления работают!'
  },
  uk: {
    newEvent: 'Нове заняття', newSeries: 'Новий регулярний розклад', updatedEvent: 'Заняття змінено',
    cancelledEvent: 'Заняття скасовано', restoredEvent: 'Заняття відновлено', reminderSoon: 'Незабаром заняття',
    paidConfirmed: 'Оплату підтверджено', payClaimed: 'Позначено оплату в PayPal', payRejected: 'Переказ поки не надійшов у PayPal',
    newPayment: 'Нове нагадування про оплату', attPresent: 'На занятті', attAbsent: 'Не на занятті',
    absenceReported: 'Пропуск заняття', absenceCleared: 'Буде на занятті', newNotice: 'Нове оголошення',
    newMessage: 'Нове повідомлення', newMedia: 'Новий матеріал у медіатеці', testTitle: 'StepTogether', testBody: 'Фонові сповіщення працюють!'
  },
  de: {
    newEvent: 'Neuer Termin', newSeries: 'Neuer wiederkehrender Plan', updatedEvent: 'Termin geändert',
    cancelledEvent: 'Termin abgesagt', restoredEvent: 'Termin wiederhergestellt', reminderSoon: 'Bald beginnt der Termin',
    paidConfirmed: 'Zahlung bestätigt', payClaimed: 'PayPal-Zahlung gemeldet', payRejected: 'Zahlung noch nicht bei PayPal eingegangen',
    newPayment: 'Neue Zahlungserinnerung', attPresent: 'Beim Training', attAbsent: 'Nicht anwesend',
    absenceReported: 'Abwesenheit gemeldet', absenceCleared: 'Nimmt doch teil', newNotice: 'Neue Ankündigung',
    newMessage: 'Neue Nachricht', newMedia: 'Neue Datei in der Mediathek', testTitle: 'StepTogether', testBody: 'Hintergrundbenachrichtigungen sind aktiv!'
  },
  en: {
    newEvent: 'New session', newSeries: 'New recurring schedule', updatedEvent: 'Session updated',
    cancelledEvent: 'Session cancelled', restoredEvent: 'Session restored', reminderSoon: 'Upcoming session',
    paidConfirmed: 'Payment confirmed', payClaimed: 'PayPal payment reported', payRejected: 'Payment not received in PayPal yet',
    newPayment: 'New payment reminder', attPresent: 'At session', attAbsent: 'Not at session',
    absenceReported: 'Absence reported', absenceCleared: 'Will attend', newNotice: 'New announcement',
    newMessage: 'New message', newMedia: 'New media file', testTitle: 'StepTogether', testBody: 'Background notifications are working!'
  },
  pl: {
    newEvent: 'Nowe zajęcia', newSeries: 'Nowy stały harmonogram', updatedEvent: 'Zajęcia zmienione',
    cancelledEvent: 'Zajęcia odwołane', restoredEvent: 'Zajęcia przywrócone', reminderSoon: 'Wkrótce zajęcia',
    paidConfirmed: 'Płatność potwierdzona', payClaimed: 'Zgłoszono wpłatę PayPal', payRejected: 'Wpłata nie dotarła jeszcze na PayPal',
    newPayment: 'Nowe przypomnienie o płatności', attPresent: 'Na zajęciach', attAbsent: 'Nieobecny na zajęciach',
    absenceReported: 'Zgłoszono nieobecność', absenceCleared: 'Będzie na zajęciach', newNotice: 'Nowe ogłoszenie',
    newMessage: 'Nowa wiadomość', newMedia: 'Nowy materiał w bibliotece', testTitle: 'StepTogether', testBody: 'Powiadomienia w tle działają!'
  },
  fr: {
    newEvent: 'Nouvelle séance', newSeries: 'Nouveau planning récurrent', updatedEvent: 'Séance modifiée',
    cancelledEvent: 'Séance annulée', restoredEvent: 'Séance rétablie', reminderSoon: 'Séance bientôt',
    paidConfirmed: 'Paiement confirmé', payClaimed: 'Paiement PayPal signalé', payRejected: 'Paiement non reçu sur PayPal',
    newPayment: 'Nouveau rappel de paiement', attPresent: 'Présent à la séance', attAbsent: 'Absent à la séance',
    absenceReported: 'Absence signalée', absenceCleared: 'Sera présent', newNotice: 'Nouvelle annonce',
    newMessage: 'Nouveau message', newMedia: 'Nouveau fichier média', testTitle: 'StepTogether', testBody: 'Les notifications en arrière-plan fonctionnent !'
  },
  es: {
    newEvent: 'Nueva sesión', newSeries: 'Nuevo horario recurrente', updatedEvent: 'Sesión modificada',
    cancelledEvent: 'Sesión cancelada', restoredEvent: 'Sesión restablecida', reminderSoon: 'Sesión próxima',
    paidConfirmed: 'Pago confirmado', payClaimed: 'Pago por PayPal enviado', payRejected: 'Pago aún no recibido en PayPal',
    newPayment: 'Nuevo recordatorio de pago', attPresent: 'En la sesión', attAbsent: 'No está en la sesión',
    absenceReported: 'Ausencia avisada', absenceCleared: 'Asistirá a la sesión', newNotice: 'Nuevo aviso',
    newMessage: 'Nuevo mensaje', newMedia: 'Nuevo archivo multimedia', testTitle: 'StepTogether', testBody: '¡Las notificaciones en segundo plano funcionan!'
  },
  it: {
    newEvent: 'Nuova lezione', newSeries: 'Nuovo calendario ricorrente', updatedEvent: 'Lezione modificata',
    cancelledEvent: 'Lezione annullata', restoredEvent: 'Lezione ripristinata', reminderSoon: 'Lezione tra poco',
    paidConfirmed: 'Pagamento confermato', payClaimed: 'Pagamento PayPal segnalato', payRejected: 'Pagamento non ancora ricevuto su PayPal',
    newPayment: 'Nuovo promemoria di pagamento', attPresent: 'Alla lezione', attAbsent: 'Assente alla lezione',
    absenceReported: 'Assenza segnalata', absenceCleared: 'Sarà presente', newNotice: 'Nuovo avviso',
    newMessage: 'Nuovo messaggio', newMedia: 'Nuovo file multimediale', testTitle: 'StepTogether', testBody: 'Le notifiche in background funzionano!'
  },
  cs: {
    newEvent: 'Nová lekce', newSeries: 'Nový pravidelný rozvrh', updatedEvent: 'Lekce změněna',
    cancelledEvent: 'Lekce zrušena', restoredEvent: 'Lekce obnovena', reminderSoon: 'Brzy lekce',
    paidConfirmed: 'Platba potvrzena', payClaimed: 'Nahlášena platba PayPal', payRejected: 'Platba zatím nedorazila na PayPal',
    newPayment: 'Nová připomínka platby', attPresent: 'Na lekci', attAbsent: 'Nepřítomen na lekci',
    absenceReported: 'Nahlášena neúčast', absenceCleared: 'Zúčastní se', newNotice: 'Nové oznámení',
    newMessage: 'Nová zpráva', newMedia: 'Nový soubor v médiích', testTitle: 'StepTogether', testBody: 'Oznámení na pozadí fungují!'
  },
  sk: {
    newEvent: 'Nová lekcia', newSeries: 'Nový pravidelný rozvrh', updatedEvent: 'Lekcia zmenená',
    cancelledEvent: 'Lekcia zrušená', restoredEvent: 'Lekcia obnovená', reminderSoon: 'Čoskoro lekcia',
    paidConfirmed: 'Platba potvrdená', payClaimed: 'Nahlásená platba PayPal', payRejected: 'Platba zatiaľ neprišla na PayPal',
    newPayment: 'Nová pripomienka platby', attPresent: 'Na lekcii', attAbsent: 'Neprítomný na lekcii',
    absenceReported: 'Nahlásená neúčasť', absenceCleared: 'Zúčastní sa', newNotice: 'Nové oznámenie',
    newMessage: 'Nová správa', newMedia: 'Nový súbor v médiách', testTitle: 'StepTogether', testBody: 'Upozornenia na pozadí fungujú!'
  },
  pt: {
    newEvent: 'Nova aula', newSeries: 'Novo horário recorrente', updatedEvent: 'Aula alterada',
    cancelledEvent: 'Aula cancelada', restoredEvent: 'Aula restaurada', reminderSoon: 'Aula em breve',
    paidConfirmed: 'Pagamento confirmado', payClaimed: 'Pagamento PayPal informado', payRejected: 'Pagamento ainda não recebido no PayPal',
    newPayment: 'Novo lembrete de pagamento', attPresent: 'Presente na aula', attAbsent: 'Ausente na aula',
    absenceReported: 'Ausência informada', absenceCleared: 'Irá comparecer', newNotice: 'Novo aviso',
    newMessage: 'Nova mensagem', newMedia: 'Novo ficheiro multimédia', testTitle: 'StepTogether', testBody: 'As notificações em segundo plano estão ativas!'
  },
  nl: {
    newEvent: 'Nieuwe les', newSeries: 'Nieuw vast rooster', updatedEvent: 'Les gewijzigd',
    cancelledEvent: 'Les geannuleerd', restoredEvent: 'Les hersteld', reminderSoon: 'Les begint binnenkort',
    paidConfirmed: 'Betaling bevestigd', payClaimed: 'PayPal-betaling gemeld', payRejected: 'Betaling nog niet ontvangen op PayPal',
    newPayment: 'Nieuwe betalingsherinnering', attPresent: 'Aanwezig bij les', attAbsent: 'Niet aanwezig',
    absenceReported: 'Afwezigheid gemeld', absenceCleared: 'Komt toch', newNotice: 'Nieuwe aankondiging',
    newMessage: 'Nieuw bericht', newMedia: 'Nieuw mediabestand', testTitle: 'StepTogether', testBody: 'Achtergrondmeldingen werken!'
  },
  da: {
    newEvent: 'Ny træning', newSeries: 'Nyt fast skema', updatedEvent: 'Træning ændret',
    cancelledEvent: 'Træning aflyst', restoredEvent: 'Træning genoprettet', reminderSoon: 'Træning starter snart',
    paidConfirmed: 'Betaling bekræftet', payClaimed: 'PayPal-betaling registreret', payRejected: 'Betaling endnu ikke modtaget på PayPal',
    newPayment: 'Ny betalingspåmindelse', attPresent: 'Til stede', attAbsent: 'Ikke til stede',
    absenceReported: 'Fravær meldt', absenceCleared: 'Deltager alligevel', newNotice: 'Ny meddelelse',
    newMessage: 'Ny besked', newMedia: 'Ny mediefil', testTitle: 'StepTogether', testBody: 'Baggrundsnotifikationer virker!'
  },
  sv: {
    newEvent: 'Ny träning', newSeries: 'Nytt fast schema', updatedEvent: 'Träning ändrad',
    cancelledEvent: 'Träning inställd', restoredEvent: 'Träning återställd', reminderSoon: 'Träning börjar snart',
    paidConfirmed: 'Betalning bekräftad', payClaimed: 'PayPal-betalning rapporterad', payRejected: 'Betalning har ännu inte inkommit på PayPal',
    newPayment: 'Ny betalningspåminnelse', attPresent: 'Närvarande', attAbsent: 'Frånvarande',
    absenceReported: 'Frånvaro anmäld', absenceCleared: 'Kommer att delta', newNotice: 'Nytt meddelande',
    newMessage: 'Nytt chattmeddelande', newMedia: 'Ny mediafil', testTitle: 'StepTogether', testBody: 'Bakgrundsnotiser fungerar!'
  },
  nb: {
    newEvent: 'Ny trening', newSeries: 'Ny fast timeplan', updatedEvent: 'Trening endret',
    cancelledEvent: 'Trening avlyst', restoredEvent: 'Trening gjenopprettet', reminderSoon: 'Trening starter snart',
    paidConfirmed: 'Betaling bekreftet', payClaimed: 'PayPal-betaling meldt', payRejected: 'Betaling ennå ikke mottatt på PayPal',
    newPayment: 'Ny betalingspåminnelse', attPresent: 'Til stede', attAbsent: 'Ikke til stede',
    absenceReported: 'Fravær meldt', absenceCleared: 'Deltar likevel', newNotice: 'Ny kunngjøring',
    newMessage: 'Ny melding', newMedia: 'Ny mediefil', testTitle: 'StepTogether', testBody: 'Bakgrunnsvarsler fungerer!'
  },
  fi: {
    newEvent: 'Uusi harjoitus', newSeries: 'Uusi toistuva aikataulu', updatedEvent: 'Harjoitus muuttunut',
    cancelledEvent: 'Harjoitus peruttu', restoredEvent: 'Harjoitus palautettu', reminderSoon: 'Harjoitus alkaa pian',
    paidConfirmed: 'Maksu vahvistettu', payClaimed: 'PayPal-maksu ilmoitettu', payRejected: 'Maksu ei ole vielä saapunut PayPaliin',
    newPayment: 'Uusi maksumuistutus', attPresent: 'Paikalla', attAbsent: 'Poissa',
    absenceReported: 'Poissaolo ilmoitettu', absenceCleared: 'Osallistuu', newNotice: 'Uusi ilmoitus',
    newMessage: 'Uusi viesti', newMedia: 'Uusi mediatiedosto', testTitle: 'StepTogether', testBody: 'Taustailmoitukset toimivat!'
  },
  et: {
    newEvent: 'Uus treening', newSeries: 'Uus püsiajakava', updatedEvent: 'Treening muudetud',
    cancelledEvent: 'Treening tühistatud', restoredEvent: 'Treening taastatud', reminderSoon: 'Treening algab peagi',
    paidConfirmed: 'Makse kinnitatud', payClaimed: 'PayPali makse märgitud', payRejected: 'Makse pole veel PayPali laekunud',
    newPayment: 'Uus makse meeldetuletus', attPresent: 'Kohal', attAbsent: 'Puudub',
    absenceReported: 'Puudumisest teatatud', absenceCleared: 'Osaleb', newNotice: 'Uus teadaanne',
    newMessage: 'Uus sõnum', newMedia: 'Uus meediafail', testTitle: 'StepTogether', testBody: 'Taustateavitused töötavad!'
  },
  lv: {
    newEvent: 'Jauns treniņš', newSeries: 'Jauns regulārs grafiks', updatedEvent: 'Treniņš mainīts',
    cancelledEvent: 'Treniņš atcelts', restoredEvent: 'Treniņš atjaunots', reminderSoon: 'Drīz sāksies treniņš',
    paidConfirmed: 'Maksājums apstiprināts', payClaimed: 'Atzīmēts PayPal maksājums', payRejected: 'Maksājums vēl nav saņemts PayPal',
    newPayment: 'Jauns maksājuma atgādinājums', attPresent: 'Nodarbībā', attAbsent: 'Nav nodarbībā',
    absenceReported: 'Paziņots par kavējumu', absenceCleared: 'Piedalīsies', newNotice: 'Jauns paziņojums',
    newMessage: 'Jauna ziņa', newMedia: 'Jauns multivides fails', testTitle: 'StepTogether', testBody: 'Fona paziņojumi darbojas!'
  },
  lt: {
    newEvent: 'Nauja treniruotė', newSeries: 'Naujas nuolatinis tvarkaraštis', updatedEvent: 'Treniruotė pakeista',
    cancelledEvent: 'Treniruotė atšaukta', restoredEvent: 'Treniruotė atkurta', reminderSoon: 'Netrukus treniruotė',
    paidConfirmed: 'Mokėjimas patvirtintas', payClaimed: 'Pažymėtas PayPal mokėjimas', payRejected: 'Mokėjimas dar negautas į PayPal',
    newPayment: 'Naujas mokėjimo priminimas', attPresent: 'Treniruotėje', attAbsent: 'Nėra treniruotėje',
    absenceReported: 'Pranešta apie neatvykimą', absenceCleared: 'Dalyvaus', newNotice: 'Naujas skelbimas',
    newMessage: 'Nauja žinutė', newMedia: 'Naujas medijos failas', testTitle: 'StepTogether', testBody: 'Foniniai pranešimai veikia!'
  },
  ro: {
    newEvent: 'Antrenament nou', newSeries: 'Program recurent nou', updatedEvent: 'Antrenament modificat',
    cancelledEvent: 'Antrenament anulat', restoredEvent: 'Antrenament restabilit', reminderSoon: 'Antrenament în curând',
    paidConfirmed: 'Plată confirmată', payClaimed: 'Plată PayPal raportată', payRejected: 'Plata nu a sosit încă în PayPal',
    newPayment: 'Memento nou de plată', attPresent: 'Prezent', attAbsent: 'Absent',
    absenceReported: 'Absență anunțată', absenceCleared: 'Va participa', newNotice: 'Anunț nou',
    newMessage: 'Mesaj nou', newMedia: 'Fișier media nou', testTitle: 'StepTogether', testBody: 'Notificările în fundal funcționează!'
  },
  bg: {
    newEvent: 'Нова тренировка', newSeries: 'Нов редовен график', updatedEvent: 'Тренировката е променена',
    cancelledEvent: 'Тренировката е отменена', restoredEvent: 'Тренировката е възстановена', reminderSoon: 'Скоро започва тренировка',
    paidConfirmed: 'Плащането е потвърдено', payClaimed: 'Отбелязано плащане в PayPal', payRejected: 'Преводът още не е постъпил в PayPal',
    newPayment: 'Ново напомняне за плащане', attPresent: 'На тренировка', attAbsent: 'Отсъства',
    absenceReported: 'Съобщено отсъствие', absenceCleared: 'Ще присъства', newNotice: 'Ново съобщение',
    newMessage: 'Ново съобщение в чата', newMedia: 'Нов медиен файл', testTitle: 'StepTogether', testBody: 'Фоновите известия работят!'
  },
  hu: {
    newEvent: 'Új edzés', newSeries: 'Új rendszeres órarend', updatedEvent: 'Edzés módosítva',
    cancelledEvent: 'Edzés elmarad', restoredEvent: 'Edzés visszaállítva', reminderSoon: 'Hamarosan kezdődik az edzés',
    paidConfirmed: 'Befizetés megerősítve', payClaimed: 'PayPal-fizetés jelezve', payRejected: 'A befizetés még nem érkezett meg PayPalra',
    newPayment: 'Új fizetési emlékeztető', attPresent: 'Jelen van', attAbsent: 'Hiányzik',
    absenceReported: 'Hiányzás jelezve', absenceCleared: 'Részt vesz', newNotice: 'Új közlemény',
    newMessage: 'Új üzenet', newMedia: 'Új médiafájl', testTitle: 'StepTogether', testBody: 'A háttérértesítések működnek!'
  },
  el: {
    newEvent: 'Νέα προπόνηση', newSeries: 'Νέο επαναλαμβανόμενο πρόγραμμα', updatedEvent: 'Η προπόνηση άλλαξε',
    cancelledEvent: 'Η προπόνηση ακυρώθηκε', restoredEvent: 'Η προπόνηση επανήλθε', reminderSoon: 'Προπόνηση σύντομα',
    paidConfirmed: 'Η πληρωμή επιβεβαιώθηκε', payClaimed: 'Δηλώθηκε πληρωμή PayPal', payRejected: 'Η πληρωμή δεν ελήφθη ακόμη στο PayPal',
    newPayment: 'Νέα υπενθύμιση πληρωμής', attPresent: 'Παρών', attAbsent: 'Απών',
    absenceReported: 'Δηλώθηκε απουσία', absenceCleared: 'Θα παρευρεθεί', newNotice: 'Νέα ανακοίνωση',
    newMessage: 'Νέο μήνυμα', newMedia: 'Νέο αρχείο πολυμέσων', testTitle: 'StepTogether', testBody: 'Οι ειδοποιήσεις παρασκηνίου λειτουργούν!'
  },
  hr: {
    newEvent: 'Novi trening', newSeries: 'Novi redovni raspored', updatedEvent: 'Trening izmijenjen',
    cancelledEvent: 'Trening otkazan', restoredEvent: 'Trening vraćen', reminderSoon: 'Uskoro trening',
    paidConfirmed: 'Uplata potvrđena', payClaimed: 'Prijavljena PayPal uplata', payRejected: 'Uplata još nije stigla na PayPal',
    newPayment: 'Novi podsjetnik za uplatu', attPresent: 'Na treningu', attAbsent: 'Nije na treningu',
    absenceReported: 'Prijavljen izostanak', absenceCleared: 'Dolazi na trening', newNotice: 'Nova obavijest',
    newMessage: 'Nova poruka', newMedia: 'Nova medijska datoteka', testTitle: 'StepTogether', testBody: 'Pozadinske obavijesti rade!'
  },
  sl: {
    newEvent: 'Nov trening', newSeries: 'Nov redni urnik', updatedEvent: 'Trening spremenjen',
    cancelledEvent: 'Trening odpovedan', restoredEvent: 'Trening obnovljen', reminderSoon: 'Kmalu trening',
    paidConfirmed: 'Plačilo potrjeno', payClaimed: 'Označeno PayPal plačilo', payRejected: 'Plačilo še ni prispelo na PayPal',
    newPayment: 'Nov opomnik za plačilo', attPresent: 'Na treningu', attAbsent: 'Odsoten',
    absenceReported: 'Sporočena odsotnost', absenceCleared: 'Se bo udeležil', newNotice: 'Novo obvestilo',
    newMessage: 'Novo sporočilo', newMedia: 'Nova medijska datoteka', testTitle: 'StepTogether', testBody: 'Obvestila v ozadju delujejo!'
  },
  sr: {
    newEvent: 'Нови тренинг', newSeries: 'Нови редовни распоред', updatedEvent: 'Тренинг измењен',
    cancelledEvent: 'Тренинг отказан', restoredEvent: 'Тренинг враћен', reminderSoon: 'Ускоро тренинг',
    paidConfirmed: 'Уплата потврђена', payClaimed: 'Означена PayPal уплата', payRejected: 'Уплата још није стигла на PayPal',
    newPayment: 'Нови подсетник за уплату', attPresent: 'На тренингу', attAbsent: 'Одсутан',
    absenceReported: 'Пријављен изостанак', absenceCleared: 'Долази на тренинг', newNotice: 'Ново обавештење',
    newMessage: 'Нова порука', newMedia: 'Нова медијска датотека', testTitle: 'StepTogether', testBody: 'Позадинска обавештења раде!'
  },
  bs: {
    newEvent: 'Novi trening', newSeries: 'Novi redovni raspored', updatedEvent: 'Trening izmijenjen',
    cancelledEvent: 'Trening otkazan', restoredEvent: 'Trening vraćen', reminderSoon: 'Uskoro trening',
    paidConfirmed: 'Uplata potvrđena', payClaimed: 'Prijavljena PayPal uplata', payRejected: 'Uplata još nije stigla na PayPal',
    newPayment: 'Novi podsjetnik za uplatu', attPresent: 'Na treningu', attAbsent: 'Odsutan',
    absenceReported: 'Prijavljen izostanak', absenceCleared: 'Dolazi na trening', newNotice: 'Nova obavijest',
    newMessage: 'Nova poruka', newMedia: 'Nova medijska datoteka', testTitle: 'StepTogether', testBody: 'Pozadinske obavijesti rade!'
  },
  sq: {
    newEvent: 'Stërvitje e re', newSeries: 'Orar i ri i rregullt', updatedEvent: 'Stërvitja u ndryshua',
    cancelledEvent: 'Stërvitja u anulua', restoredEvent: 'Stërvitja u rikthye', reminderSoon: 'Stërvitja fillon së shpejti',
    paidConfirmed: 'Pagesa u konfirmua', payClaimed: 'Pagesa PayPal u raportua', payRejected: 'Pagesa ende nuk ka mbërritur në PayPal',
    newPayment: 'Kujtesë e re pagese', attPresent: 'I pranishëm', attAbsent: 'Mungon',
    absenceReported: 'Mungesa u njoftua', absenceCleared: 'Do të marrë pjesë', newNotice: 'Njoftim i ri',
    newMessage: 'Mesazh i ri', newMedia: 'Skedar i ri media', testTitle: 'StepTogether', testBody: 'Njoftimet në sfond funksionojnë!'
  },
  mk: {
    newEvent: 'Нов тренинг', newSeries: 'Нов редовен распоред', updatedEvent: 'Тренингот е променет',
    cancelledEvent: 'Тренингот е откажан', restoredEvent: 'Тренингот е вратен', reminderSoon: 'Наскоро тренинг',
    paidConfirmed: 'Уплатата е потврдена', payClaimed: 'Означена PayPal уплата', payRejected: 'Уплатата сè уште не е пристигната на PayPal',
    newPayment: 'Нов потсетник за уплата', attPresent: 'Присутен', attAbsent: 'Отсутен',
    absenceReported: 'Пријавено отсуство', absenceCleared: 'Ќе присуствува', newNotice: 'Ново известување',
    newMessage: 'Нова порака', newMedia: 'Нова медиумска датотека', testTitle: 'StepTogether', testBody: 'Позадинските известувања работат!'
  },
  tr: {
    newEvent: 'Yeni antrenman', newSeries: 'Yeni düzenli program', updatedEvent: 'Antrenman güncellendi',
    cancelledEvent: 'Antrenman iptal edildi', restoredEvent: 'Antrenman geri alındı', reminderSoon: 'Yakında antrenman',
    paidConfirmed: 'Ödeme onaylandı', payClaimed: 'PayPal ödemesi bildirildi', payRejected: 'Ödeme henüz PayPal hesabına ulaşmadı',
    newPayment: 'Yeni ödeme hatırlatması', attPresent: 'Derste', attAbsent: 'Derste değil',
    absenceReported: 'Devamsızlık bildirildi', absenceCleared: 'Katılacak', newNotice: 'Yeni duyuru',
    newMessage: 'Yeni mesaj', newMedia: 'Yeni medya dosyası', testTitle: 'StepTogether', testBody: 'Arka plan bildirimleri çalışıyor!'
  },
  is: {
    newEvent: 'Ný æfing', newSeries: 'Ný föst stundaskrá', updatedEvent: 'Æfingu breytt',
    cancelledEvent: 'Æfing fellur niður', restoredEvent: 'Æfing endurheimt', reminderSoon: 'Æfing hefst bráðum',
    paidConfirmed: 'Greiðsla staðfest', payClaimed: 'PayPal-greiðsla tilkynnt', payRejected: 'Greiðsla hefur ekki enn borist á PayPal',
    newPayment: 'Ný greiðsluáminning', attPresent: 'Mætt(ur)', attAbsent: 'Fjarverandi',
    absenceReported: 'Tilkynnt um fjarveru', absenceCleared: 'Mætir', newNotice: 'Ný tilkynning',
    newMessage: 'Ný skilaboð', newMedia: 'Ný margmiðlunarskrá', testTitle: 'StepTogether', testBody: 'Bakgrunnstilkynningar virka!'
  }
};

export function pushText(lang, key) {
  const short = normalizeAppLang(lang, 'en');
  if (QUOTA_PUSH_COPY[key]) {
    return QUOTA_PUSH_COPY[key][short] || QUOTA_PUSH_COPY[key].en;
  }
  return (PUSH_COPY[short] || PUSH_COPY.en)[key] || PUSH_COPY.en[key] || key;
}

const QUOTA_PUSH_COPY = {
  quotaCoachUnlockedTitle: {
    en: 'Coach limit expanded', ru: 'Лимит Coach расширен', de: 'Coach-Limit erweitert', fr: 'Limite de Coach augmentée', es: 'Límite de Coach ampliado', it: 'Limite Coach ampliato', pl: 'Limit Coach zwiększony', uk: 'Ліміт Coach розширено', cs: 'Limit Coach navýšen', sk: 'Limit Coach navýšený', pt: 'Limite de Coach aumentado', nl: 'Coach-limiet verhoogd', da: 'Coach-grænse udvidet', sv: 'Coach-gräns utökad', nb: 'Coach-grense utvidet', fi: 'Coach-raja laajennettu', et: 'Coach limiit suurendatud', lv: 'Coach limits palielināts', lt: 'Coach limitas padidintas', ro: 'Limita de Coach extinsă', bg: 'Лимитът за Coach е разширен', hu: 'Coach-limit bővítve', el: 'Το όριο Coach αυξήθηκε', hr: 'Limit za Coach proširen', sl: 'Omejitev za Coach razširjena', sr: 'Лимит за Coach проширен', bs: 'Limit za Coach proširen', sq: 'Limiti i Coach u zgjerua', mk: 'Лимитот за Coach е проширен', tr: 'Coach limiti artırıldı', is: 'Coach-mörk stækkuð'
  },
  quotaCoachUnlockedBody: {
    en: 'You can now add another Coach (available slots: {0}).', ru: 'Теперь вы можете добавить ещё одного Coach (доступно: {0}).', de: 'Du kannst jetzt einen weiteren Coach hinzufügen (verfügbar: {0}).', fr: 'Vous pouvez maintenant ajouter un autre Coach (disponibles : {0}).', es: 'Ahora puedes añadir otro Coach (disponibles: {0}).', it: 'Ora puoi aggiungere un altro Coach (disponibili: {0}).', pl: 'Możesz teraz dodać kolejnego Coach (dostępne: {0}).', uk: 'Тепер ви можете додати ще одного Coach (доступно: {0}).', cs: 'Nyní můžete přidat dalšího Coach (dostupné: {0}).', sk: 'Teraz môžete pridať ďalšieho Coach (dostupné: {0}).', pt: 'Já pode adicionar mais um Coach (disponíveis: {0}).', nl: 'Je kunt nu nog een Coach toevoegen (beschikbaar: {0}).', da: 'Du kan nu tilføje endnu en Coach (tilgængelige: {0}).', sv: 'Du kan nu lägga till ännu en Coach (tillgängliga: {0}).', nb: 'Du kan nå legge til en Coach til (tilgjengelig: {0}).', fi: 'Voit nyt lisätä uuden Coach (käytettävissä: {0}).', et: 'Saad nüüd lisada veel ühe Coach (saadaval: {0}).', lv: 'Tagad varat pievienot vēl vienu Coach (pieejami: {0}).', lt: 'Dabar galite pridėti dar vieną Coach (galima: {0}).', ro: 'Acum poți adăuga încă un Coach (disponibili: {0}).', bg: 'Вече можете да добавите още един Coach (налични: {0}).', hu: 'Most már hozzáadhat még egy Coach-ot (elérhető: {0}).', el: 'Μπορείτε τώρα να προσθέσετε άλλον έναν Coach (διαθέσιμοι: {0}).', hr: 'Sada možete dodati još jednog Coach (dostupno: {0}).', sl: 'Zdaj lahko dodate še enega Coach (na voljo: {0}).', sr: 'Сада можете додати још једног Coach (доступно: {0}).', bs: 'Sada možete dodati još jednog Coach (dostupno: {0}).', sq: 'Tani mund të shtoni një Coach tjetër (të disponueshëm: {0}).', mk: 'Сега можете да додадете уште еден Coach (достапно: {0}).', tr: 'Artık bir Coach daha ekleyebilirsiniz (kullanılabilir: {0}).', is: 'Þú getur nú bætt við öðrum Coach (í boði: {0}).'
  },
  quotaGroupUnlockedTitle: {
    en: 'Group limit expanded', ru: 'Лимит групп расширен', de: 'Gruppen-Limit erweitert', fr: 'Limite de groupes augmentée', es: 'Límite de grupos ampliado', it: 'Limite gruppi ampliato', pl: 'Limit grup zwiększony', uk: 'Ліміт груп розширено', cs: 'Limit skupin navýšen', sk: 'Limit skupín navýšený', pt: 'Limite de grupos aumentado', nl: 'Groepslimiet verhoogd', da: 'Gruppegrænse udvidet', sv: 'Gruppgräns utökad', nb: 'Gruppegrense utvidet', fi: 'Ryhmäraja laajennettu', et: 'Rühmade limiit suurendatud', lv: 'Grupu limits palielināts', lt: 'Grupių limitas padidintas', ro: 'Limita de grupuri extinsă', bg: 'Лимитът за групи е разширен', hu: 'Csoportlimit bővítve', el: 'Το όριο ομάδων αυξήθηκε', hr: 'Limit grupa proširen', sl: 'Omejitev skupin razširjena', sr: 'Лимит група проширен', bs: 'Limit grupa proširen', sq: 'Limiti i grupeve u zgjerua', mk: 'Лимитот за групи е проширен', tr: 'Grup limiti artırıldı', is: 'Hópamörk stækkuð'
  },
  quotaGroupUnlockedBody: {
    en: 'You can now create another group (available groups: {0}).', ru: 'Теперь вы можете создать ещё одну группу (доступно групп: {0}).', de: 'Du kannst jetzt eine weitere Gruppe erstellen (verfügbar: {0}).', fr: 'Vous pouvez maintenant créer un autre groupe (disponibles : {0}).', es: 'Ahora puedes crear otro grupo (disponibles: {0}).', it: 'Ora puoi creare un altro gruppo (disponibili: {0}).', pl: 'Możesz teraz utworzyć kolejną grupę (dostępne: {0}).', uk: 'Тепер ви можете створити ще одну групу (доступно: {0}).', cs: 'Nyní můžete vytvořit další skupinu (dostupné: {0}).', sk: 'Teraz môžete vytvoriť ďalšiu skupinu (dostupné: {0}).', pt: 'Já pode criar mais um grupo (disponíveis: {0}).', nl: 'Je kunt nu nog een groep aanmaken (beschikbaar: {0}).', da: 'Du kan nu oprette endnu en gruppe (tilgængelige: {0}).', sv: 'Du kan nu skapa ännu en grupp (tillgängliga: {0}).', nb: 'Du kan nå opprette en gruppe til (tilgjengelig: {0}).', fi: 'Voit nyt luoda uuden ryhmän (käytettävissä: {0}).', et: 'Saad nüüd luua veel ühe rühma (saadaval: {0}).', lv: 'Tagad varat izveidot vēl vienu grupu (pieejamas: {0}).', lt: 'Dabar galite sukurti dar vieną grupę (galima: {0}).', ro: 'Acum poți crea încă un grup (disponibile: {0}).', bg: 'Вече можете да създадете още една група (налични: {0}).', hu: 'Most már létrehozhat még egy csoportot (elérhető: {0}).', el: 'Μπορείτε τώρα να δημιουργήσετε άλλη μία ομάδα (διαθέσιμες: {0}).', hr: 'Sada možete izraditi još jednu grupu (dostupno: {0}).', sl: 'Zdaj lahko ustvarite še eno skupino (na voljo: {0}).', sr: 'Сада можете направити још једну групу (доступно: {0}).', bs: 'Sada možete kreirati još jednu grupu (dostupno: {0}).', sq: 'Tani mund të krijoni një grup tjetër (të disponueshme: {0}).', mk: 'Сега можете да креирате уште една група (достапно: {0}).', tr: 'Artık bir grup daha oluşturabilirsiniz (kullanılabilir: {0}).', is: 'Þú getur nú búið til annan hóp (í boði: {0}).'
  },
  newPollTitle: {
    en: 'New poll', ru: 'Новое голосование', de: 'Neue Abstimmung', fr: 'Nouveau sondage', es: 'Nueva votación', it: 'Nuovo sondaggio', pl: 'Nowe głosowanie', uk: 'Нове голосування', cs: 'Nové hlasování', sk: 'Nové hlasovanie', pt: 'Nova votação', nl: 'Nieuwe stemming', da: 'Ny afstemning', sv: 'Ny omröstning', nb: 'Ny avstemning', fi: 'Uusi äänestys', et: 'Uus hääletus', lv: 'Jauns balsojums', lt: 'Naujas balsavimas', ro: 'Sondaj nou', bg: 'Ново гласуване', hu: 'Új szavazás', el: 'Νέα ψηφοφορία', hr: 'Novo glasanje', sl: 'Novo glasovanje', sr: 'Ново гласање', bs: 'Novo glasanje', sq: 'Votim i ri', mk: 'Ново гласање', tr: 'Yeni oylama', is: 'Ný kosning'
  },
  pollRemindTitle: {
    en: 'Poll reminder', ru: 'Напоминание о голосовании', de: 'Erinnerung an Abstimmung', fr: 'Rappel de sondage', es: 'Recordatorio de votación', it: 'Promemoria sondaggio', pl: 'Przypomnienie o głosowaniu', uk: 'Нагадування про голосування', cs: 'Připomínka hlasování', sk: 'Pripomienka hlasovania', pt: 'Lembrete de votação', nl: 'Herinnering stemming', da: 'Påmindelse om afstemning', sv: 'Påminnelse om omröstning', nb: 'Påminnelse om avstemning', fi: 'Muistutus äänestyksestä', et: 'Hääletuse meeldetuletus', lv: 'Atgādinājums par balsojumu', lt: 'Balsavimo priminimas', ro: 'Memento sondaj', bg: 'Напомняне за гласуване', hu: 'Szavazási emlékeztető', el: 'Υπενθύμιση ψηφοφορίας', hr: 'Podsjetnik na glasanje', sl: 'Opomnik za glasovanje', sr: 'Подсетник за гласање', bs: 'Podsjetnik na glasanje', sq: 'Kujtesë për votim', mk: 'Потсетник за гласање', tr: 'Oylama hatırlatması', is: 'Áminning um kosningu'
  },
  bdayPushToday: {
    en: 'Birthday today!', ru: 'Сегодня день рождения!', de: 'Heute Geburtstag!', fr: 'Anniversaire aujourd’hui !', es: '¡Cumpleaños hoy!', it: 'Compleanno oggi!', pl: 'Dziś urodziny!', uk: 'Сьогодні день народження!', cs: 'Dnes má narozeniny!', sk: 'Dnes má narodeniny!', pt: 'Aniversário hoje!', nl: 'Vandaag jarig!', da: 'Fødselsdag i dag!', sv: 'Födelsedag idag!', nb: 'Bursdag i dag!', fi: 'Syntymäpäivä tänään!', et: 'Täna on sünnipäev!', lv: 'Šodien dzimšanas diena!', lt: 'Šiandien gimtadienis!', ro: 'Zi de naștere astăzi!', bg: 'Рожден ден днес!', hu: 'Ma van a születésnapja!', el: 'Γενέθλια σήμερα!', hr: 'Danas je rođendan!', sl: 'Danes je rojstni dan!', sr: 'Данас је рођендан!', bs: 'Danas je rođendan!', sq: 'Ditëlindja sot!', mk: 'Роденден денес!', tr: 'Bugün doğum günü!', is: 'Afmæli í dag!'
  },
  bdayPushTomorrow: {
    en: 'Birthday tomorrow', ru: 'Завтра день рождения', de: 'Morgen Geburtstag', fr: 'Anniversaire demain', es: 'Cumpleaños mañana', it: 'Compleanno domani', pl: 'Jutro urodziny', uk: 'Завтра день народження', cs: 'Zítra má narozeniny', sk: 'Zajtra má narodeniny', pt: 'Aniversário amanhã', nl: 'Morgen jarig', da: 'Fødselsdag i morgen', sv: 'Födelsedag imorgon', nb: 'Bursdag i morgen', fi: 'Syntymäpäivä huomenna', et: 'Homme on sünnipäev', lv: 'Rīt dzimšanas diena', lt: 'Rytoj gimtadienis', ro: 'Zi de naștere mâine', bg: 'Рожден ден утре', hu: 'Holnap születésnap', el: 'Γενέθλια αύριο', hr: 'Sutra je rođendan', sl: 'Jutri je rojstni dan', sr: 'Сутра је рођендан', bs: 'Sutra je rođendan', sq: 'Ditëlindja nesër', mk: 'Роденден утре', tr: 'Yarın doğum günü', is: 'Afmæli á morgun'
  },
  bdayPushIn2Days: {
    en: 'Birthday in 2 days', ru: 'Послезавтра день рождения', de: 'Übermorgen Geburtstag', fr: 'Anniversaire après-demain', es: 'Cumpleaños pasado mañana', it: 'Compleanno dopodomani', pl: 'Pojutrze urodziny', uk: 'Післязавтра день народження', cs: 'Pozítří má narozeniny', sk: 'Pozajtra má narodeniny', pt: 'Aniversário depois de amanhã', nl: 'Overmorgen jarig', da: 'Fødselsdag i overmorgen', sv: 'Födelsedag i övermorgon', nb: 'Bursdag i overimorgen', fi: 'Syntymäpäivä ylihuomenna', et: 'Ülehomme on sünnipäev', lv: 'Parīt dzimšanas diena', lt: 'Poryt gimtadienis', ro: 'Zi de naștere poimâine', bg: 'Рожден ден вдругиден', hu: 'Holnapután születésnap', el: 'Γενέθλια μεθαύριο', hr: 'Prekosutra je rođendan', sl: 'Pojutrišnjem je rojstni dan', sr: 'Прекосутра је рођендан', bs: 'Prekosutra je rođendan', sq: 'Ditëlindja pasnesër', mk: 'Роденден задутре', tr: 'Öbür gün doğum günü', is: 'Afmæli hinn daginn'
  },
  ownerBroadcastTitle: {
    en: 'Announcement from StepTogether', ru: 'Объявление StepTogether', de: 'Mitteilung von StepTogether', fr: 'Annonce de StepTogether', es: 'Aviso de StepTogether', it: 'Avviso da StepTogether', pl: 'Ogłoszenie StepTogether', uk: 'Оголошення StepTogether', cs: 'Oznámení StepTogether', sk: 'Oznámenie StepTogether', pt: 'Comunicado StepTogether', nl: 'Mededeling van StepTogether', da: 'Meddelelse fra StepTogether', sv: 'Meddelande från StepTogether', nb: 'Melding fra StepTogether', fi: 'StepTogether-tiedote', et: 'StepTogetheri teadaanne', lv: 'StepTogether paziņojums', lt: 'StepTogether pranešimas', ro: 'Anunț StepTogether', bg: 'Съобщение от StepTogether', hu: 'StepTogether közlemény', el: 'Ανακοίνωση StepTogether', hr: 'Obavijest iz StepTogethera', sl: 'Obvestilo StepTogether', sr: 'Обавештење од StepTogether', bs: 'Obavijest iz StepTogethera', sq: 'Njoftim nga StepTogether', mk: 'Известување од StepTogether', tr: 'StepTogether Duyurusu', is: 'Tilkynning frá StepTogether'
  },
  ownerGiftTitle: {
    en: 'Gift: +1 free month!', ru: 'Подарок: +1 месяц бесплатно!', de: 'Geschenk: +1 Monat kostenlos!', fr: 'Cadeau : +1 mois gratuit !', es: '¡Regalo: +1 mes gratis!', it: 'Regalo: +1 mese gratis!', pl: 'Prezent: +1 miesiąc gratis!', uk: 'Подарунок: +1 місяць безкоштовно!', cs: 'Dárek: +1 měsíc zdarma!', sk: 'Darček: +1 mesiac zadarmo!', pt: 'Presente: +1 mês grátis!', nl: 'Cadeau: +1 maand gratis!', da: 'Gave: +1 måned gratis!', sv: 'Gåva: +1 månad gratis!', nb: 'Gave: +1 måned gratis!', fi: 'Lahja: +1 ilmainen kuukausi!', et: 'Kingitus: +1 kuu tasuta!', lv: 'Dāvana: +1 mēnesis bez maksas!', lt: 'Dovana: +1 nemokamas mėnuo!', ro: 'Cadou: +1 lună gratuit!', bg: 'Подарък: +1 месец безплатно!', hu: 'Ajándék: +1 ingyenes hónap!', el: 'Δώρο: +1 μήνας δωρεάν!', hr: 'Poklon: +1 mjesec besplatno!', sl: 'Darilo: +1 mesec brezplačno!', sr: 'Поклон: +1 месец бесплатно!', bs: 'Poklon: +1 mjesec besplatno!', sq: 'Dhuratë: +1 muaj falas!', mk: 'Подарок: +1 месец бесплатно!', tr: 'Hediye: +1 ay ücretsiz!', is: 'Gjöf: +1 mánuður ókeypis!'
  },
  ownerGiftBodyFmt: {
    en: 'The platform owner gifted you 30 free days (active until {0}).', ru: 'Владелец платформы подарил вам 30 бесплатных дней (активно до {0}).', de: 'Der Plattform-Inhaber hat dir 30 kostenlose Tage geschenkt (aktiv bis {0}).', fr: 'Le propriétaire de la plateforme vous offre 30 jours gratuits (actif jusqu’au {0}).', es: 'El propietario de la plataforma te ha regalado 30 días gratis (activo hasta el {0}).', it: 'Il proprietario della piattaforma ti ha regalato 30 giorni gratuiti (attivo fino al {0}).', pl: 'Właściciel platformy podarował Ci 30 darmowych dni (aktywne do {0}).', uk: 'Власник платформи подарував вам 30 безкоштовних днів (активно до {0}).', cs: 'Majitel platformy vám daroval 30 dní zdarma (aktivní do {0}).', sk: 'Majiteľ platformy vám daroval 30 dní zadarmo (aktívne do {0}).', pt: 'O proprietário da plataforma ofereceu-lhe 30 dias grátis (ativo até {0}).', nl: 'De platformeigenaar heeft je 30 gratis dagen geschonken (actief t/m {0}).', da: 'Platformejeren har givet dig 30 gratis dage (aktiv til {0}).', sv: 'Plattformsägaren har gett dig 30 gratis dagar (aktivt till {0}).', nb: 'Plattformeieren har gitt deg 30 gratis dager (aktiv til {0}).', fi: 'Alustan omistaja lahjoitti sinulle 30 ilmaista päivää (voimassa {0} asti).', et: 'Platvormi omanik kinkis sulle 30 tasuta päeva (aktiivne kuni {0}).', lv: 'Platformas īpašnieks jums uzdāvināja 30 bezmaksas dienas (aktīvs līdz {0}).', lt: 'Platformos savininkas padovanojo jums 30 nemokamų dienų (aktyvu iki {0}).', ro: 'Proprietarul platformei ți-a oferit 30 de zile gratuite (activ până la {0}).', bg: 'Собственикът на платформата ви подари 30 безплатни дни (активно до {0}).', hu: 'A platform tulajdonosa 30 ingyenes napot ajándékozott neked (aktív eddig: {0}).', el: 'Ο ιδιοκτήτης της πλατφόρμας σάς χάρισε 30 δωρεάν ημέρες (ενεργό έως {0}).', hr: 'Vlasnik platforme poklonio vam je 30 besplatnih dana (aktivno do {0}).', sl: 'Lastnik platforme vam je podaril 30 brezplačnih dni (aktivno do {0}).', sr: 'Власник платформе вам је поклонио 30 бесплатних дана (активно до {0}).', bs: 'Vlasnik platforme poklonio vam je 30 besplatnih dana (aktivno do {0}).', sq: 'Pronari i platformës ju dhuroi 30 ditë falas (aktive deri më {0}).', mk: 'Сопственикот на платформата ви подари 30 бесплатни денови (активно до {0}).', tr: 'Platform sahibi size 30 ücretsiz gün hediye etti ({0} tarihine kadar aktif).', is: 'Eigandi kerfisins gaf þér 30 ókeypis daga (virkt til {0}).'
  },
  adFreeUnlockedTitle: {
    en: 'Ad-free year activated', ru: 'Год без рекламы включён', de: 'Werbefreies Jahr aktiviert', fr: 'Année sans publicité activée', es: 'Año sin anuncios activado', it: 'Anno senza pubblicità attivato', pl: 'Rok bez reklam aktywowany', uk: 'Рік без реклами увімкнено', cs: 'Rok bez reklam aktivován', sk: 'Rok bez reklám aktivovaný', pt: 'Ano sem anúncios ativado', nl: 'Advertentievrij jaar geactiveerd', da: 'Reklamefrit år aktiveret', sv: 'Reklamfritt år aktiverat', nb: 'Reklamefritt år aktivert', fi: 'Mainokseton vuosi aktivoitu', et: 'Reklaamivaba aasta aktiveeritud', lv: 'Gads bez reklāmām aktivizēts', lt: 'Metai be reklamos aktyvuoti', ro: 'An fără reclame activat', bg: 'Година без реклами е активирана', hu: 'Reklámmentes év aktiválva', el: 'Ενεργοποιήθηκε έτος χωρίς διαφημίσεις', hr: 'Godina bez oglasa aktivirana', sl: 'Leto brez oglasov aktivirano', sr: 'Година без реклама активирана', bs: 'Godina bez oglasa aktivirana', sq: 'Viti pa reklama u aktivizua', mk: 'Година без реклами е активирана', tr: 'Reklamsız yıl etkinleştirildi', is: 'Auglýsingalaust ár virkjað'
  },
  adFreeUnlockedBodyFmt: {
    en: 'Ads are disabled for your account until {0}.', ru: 'Реклама в вашем аккаунте отключена до {0}.', de: 'Werbung ist für dein Konto bis zum {0} deaktiviert.', fr: 'Les publicités sont désactivées sur votre compte jusqu’au {0}.', es: 'Los anuncios están desactivados en tu cuenta hasta el {0}.', it: 'La pubblicità è disattivata sul tuo account fino al {0}.', pl: 'Reklamy na Twoim koncie są wyłączone do {0}.', uk: 'Рекламу у вашому акаунті вимкнено до {0}.', cs: 'Reklamy jsou na vašem účtu vypnuty do {0}.', sk: 'Reklamy sú na vašom účte vypnuté do {0}.', pt: 'Os anúncios estão desativados na sua conta até {0}.', nl: 'Advertenties zijn voor je account uitgeschakeld t/m {0}.', da: 'Reklamer er slået fra på din konto indtil {0}.', sv: 'Reklam är avstängd för ditt konto till {0}.', nb: 'Reklame er slått av for kontoen din til {0}.', fi: 'Mainokset on poistettu käytöstä tililläsi {0} asti.', et: 'Reklaamid on sinu kontol välja lülitatud kuni {0}.', lv: 'Reklāmas jūsu kontā ir atslēgtas līdz {0}.', lt: 'Reklama jūsų paskyroje išjungta iki {0}.', ro: 'Reclamele sunt dezactivate în contul tău până la {0}.', bg: 'Рекламите във вашия профил са изключени до {0}.', hu: 'A hirdetések ki vannak kapcsolva a fiókodban eddig: {0}.', el: 'Οι διαφημίσεις απενεργοποιήθηκαν στον λογαριασμό σας έως {0}.', hr: 'Oglasi su isključeni na vašem računu do {0}.', sl: 'Oglasi so v vašem računu izklopljeni do {0}.', sr: 'Рекламе су искључене на вашем налогу до {0}.', bs: 'Oglasi su isključeni na vašem računu do {0}.', sq: 'Reklamat janë çaktivizuar në llogarinë tuaj deri më {0}.', mk: 'Рекламите на вашата сметка се исклучени до {0}.', tr: 'Hesabınızda reklamlar {0} tarihine kadar kapatıldı.', is: 'Slökkt er á auglýsingum á reikningnum þínum til {0}.'
  },
  ownerSubExtendedTitle: {
    en: 'Subscription updated', ru: 'Подписка обновлена', de: 'Abonnement aktualisiert', fr: 'Abonnement mis à jour', es: 'Suscripción actualizada', it: 'Abbonamento aggiornato', pl: 'Subskrypcja zaktualizowana', uk: 'Підписку оновлено', cs: 'Předplatné aktualizováno', sk: 'Predplatné aktualizované', pt: 'Subscrição atualizada', nl: 'Abonnement bijgewerkt', da: 'Abonnement opdateret', sv: 'Prenumeration uppdaterad', nb: 'Abonnement oppdatert', fi: 'Tilaus päivitetty', et: 'Tellimus uuendatud', lv: 'Abonements atjaunināts', lt: 'Prenumerata atnaujinta', ro: 'Abonament actualizat', bg: 'Абонаментът е обновен', hu: 'Előfizetés frissítve', el: 'Η συνδρομή ενημερώθηκε', hr: 'Pretplata ažurirana', sl: 'Naročnina posodobljena', sr: 'Претплата ажурирана', bs: 'Pretplata ažurirana', sq: 'Abonimi u përditësua', mk: 'Претплатата е ажурирана', tr: 'Abonelik güncellendi', is: 'Áskrift uppfærð'
  },
  ownerSubExtendedBodyFmt: {
    en: 'Your administrator access is active until {0}.', ru: 'Ваш доступ администратора активен до {0}.', de: 'Dein Administratoren-Zugang ist bis zum {0} aktiv.', fr: 'Votre accès administrateur est actif jusqu’au {0}.', es: 'Tu acceso de administrador está activo hasta el {0}.', it: 'Il tuo accesso amministratore è attivo fino al {0}.', pl: 'Twój dostęp administratora jest aktywny do {0}.', uk: 'Ваш доступ адміністратора активний до {0}.', cs: 'Váš přístup administrátora je aktivní do {0}.', sk: 'Váš prístup administrátora je aktívny do {0}.', pt: 'O seu acesso de administrador está ativo até {0}.', nl: 'Je beheerderstoegang is actief t/m {0}.', da: 'Din administratoradgang er aktiv indtil {0}.', sv: 'Din administratörsåtkomst är aktiv till {0}.', nb: 'Administratortilgangen din er aktiv til {0}.', fi: 'Ylläpitäjän käyttöoikeutesi on voimassa {0} asti.', et: 'Sinu administraatori ligipääs on aktiivne kuni {0}.', lv: 'Jūsu administratora piekļuve ir aktīva līdz {0}.', lt: 'Jūsų administratoriaus prieiga aktyvi iki {0}.', ro: 'Accesul tău de administrator este activ până la {0}.', bg: 'Вашият администраторски достъп е активен до {0}.', hu: 'Az adminisztrátori hozzáférésed aktív eddig: {0}.', el: 'Η πρόσβαση διαχειριστή σας είναι ενεργή έως {0}.', hr: 'Vaš administratorski pristup aktivan je do {0}.', sl: 'Vaš skrbniški dostop je aktiven do {0}.', sr: 'Ваш администраторски приступ је активан до {0}.', bs: 'Vaš administratorski pristup aktivan je do {0}.', sq: 'Qasja juaj e administratorit është aktive deri më {0}.', mk: 'Вашиот администраторски пристап е активен до {0}.', tr: 'Yönetici erişiminiz {0} tarihine kadar aktiftir.', is: 'Stjórnandaaðgangur þinn er virkur til {0}.'
  },
  ownerSubLifetimeBody: {
    en: 'Lifetime administrator access has been activated for your studio.', ru: 'Для вашего клуба включён бессрочный доступ администратора.', de: 'Unbegrenzter Administratoren-Zugang wurde für dein Studio aktiviert.', fr: 'Un accès administrateur illimité a été activé pour votre club.', es: 'Se ha activado el acceso de administrador ilimitado para tu club.', it: 'È stato attivato l’accesso amministratore illimitato per il tuo club.', pl: 'Aktywowano bezterminowy dostęp administratora dla Twojego klubu.', uk: 'Для вашого клубу увімкнено безстроковий доступ адміністратора.', cs: 'Pro váš klub byl aktivován neomezený přístup administrátora.', sk: 'Pre váš klub bol aktivovaný neobmedzený prístup administrátora.', pt: 'O acesso vitalício de administrador foi ativado para o seu clube.', nl: 'Onbeperkte beheerderstoegang is geactiveerd voor je club.', da: 'Ubegrænset administratoradgang er aktiveret for din klub.', sv: 'Obegränsad administratörsåtkomst har aktiverats för din klubb.', nb: 'Ubegrenset administratortilgang er aktivert for klubben din.', fi: 'Rajoittamaton ylläpitäjän käyttöoikeus on aktivoitu seurallesi.', et: 'Sinu klubile aktiveeriti tähtajatu administraatori ligipääs.', lv: 'Jūsu klubam ir aktivizēta beztermiņa administratora piekļuve.', lt: 'Jūsų klubui aktyvuota neterminuota administratoriaus prieiga.', ro: 'Accesul nelimitat de administrator a fost activat pentru clubul tău.', bg: 'За вашия клуб е активиран безсрочен администраторски достъп.', hu: 'Korlátlan adminisztrátori hozzáférés lett aktiválva a klubod számára.', el: 'Ενεργοποιήθηκε απεριόριστη πρόσβαση διαχειριστή για τον σύλλογό σας.', hr: 'Za vaš klub aktiviran je trajni administratorski pristup.', sl: 'Za vaš klub je bil aktiviran trajni skrbniški dostop.', sr: 'За ваш клуб је активиран трајни администраторски приступ.', bs: 'Za vaš klub aktiviran je trajni administratorski pristup.', sq: 'Qasja e pakufizuar e administratorit u aktivizua për klubin tuaj.', mk: 'За вашиот клуб е активиран неограничен администраторски пристап.', tr: 'Kulübünüz için süresiz yönetici erişimi etkinleştirildi.', is: 'Ótímabundinn stjórnandaaðgangur hefur verið virkjaður fyrir félagið þitt.'
  }
};

function safeJson(raw, fallback = {}) {
  try {
    return JSON.parse(raw || 'null') ?? fallback;
  } catch {
    return fallback;
  }
}

function pad32(buf) {
  if (buf.length === 32) return buf;
  if (buf.length > 32) return buf.subarray(buf.length - 32);
  return Buffer.concat([Buffer.alloc(32 - buf.length), buf]);
}

function formatDateLocal(d) {
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${y}-${m}-${day}`;
}

function parseQuietHHMM(raw, fallbackMin) {
  const m = typeof raw === 'string' ? raw.trim().match(/^([01]\d|2[0-3]):([0-5]\d)$/) : null;
  if (!m) return fallbackMin;
  return Number(m[1]) * 60 + Number(m[2]);
}

export function computeDaysUntilMonthDay(monthDay, refIsoDate) {
  const m = typeof monthDay === 'string' ? monthDay.trim().match(/^(\d{2})-(\d{2})$/) : null;
  const r = typeof refIsoDate === 'string' ? refIsoDate.trim().match(/^(\d{4})-(\d{2})-(\d{2})$/) : null;
  if (!m || !r) return null;
  const bm = Number(m[1]);
  const bd = Number(m[2]);
  const ry = Number(r[1]);
  const rm = Number(r[2]);
  const rd = Number(r[3]);
  const isLeap = (y) => (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
  const refUtc = Date.UTC(ry, rm - 1, rd);
  for (const cy of [ry, ry + 1]) {
    const effD = bm === 2 && bd === 29 && !isLeap(cy) ? 28 : bd;
    const candUtc = Date.UTC(cy, bm - 1, effD);
    if (candUtc >= refUtc) {
      return Math.round((candUtc - refUtc) / 86400000);
    }
  }
  return null;
}

function resolveUserLocalDateAndHour(remSettings, nowMs = Date.now()) {
  const tz = (typeof remSettings?.timeZone === 'string' && remSettings.timeZone.trim()) || 'Europe/Berlin';
  try {
    const parts = new Intl.DateTimeFormat('en-CA', {
      timeZone: tz,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      hourCycle: 'h23'
    }).formatToParts(new Date(nowMs));
    const y = parts.find((p) => p.type === 'year')?.value;
    const mo = parts.find((p) => p.type === 'month')?.value;
    const da = parts.find((p) => p.type === 'day')?.value;
    const hh = Number(parts.find((p) => p.type === 'hour')?.value);
    if (y && mo && da && Number.isInteger(hh)) {
      return { dateIso: `${y}-${mo}-${da}`, hour: hh % 24 };
    }
  } catch {}
  const d = new Date(nowMs);
  return { dateIso: formatDateLocal(d), hour: d.getHours() };
}

export function isUserInQuietHours(remSettings, nowMs = Date.now()) {
  if (!remSettings || typeof remSettings !== 'object' || !remSettings.quietHoursEnabled) return false;
  const startMin = parseQuietHHMM(remSettings.quietStart, 22 * 60);
  const endMin = parseQuietHHMM(remSettings.quietEnd, 7 * 60);
  if (startMin === endMin) return false;
  let curMin = null;
  const tz = typeof remSettings.timeZone === 'string' ? remSettings.timeZone.trim() : '';
  if (tz) {
    try {
      const parts = new Intl.DateTimeFormat('en-GB', {
        timeZone: tz,
        hour: '2-digit',
        minute: '2-digit',
        hourCycle: 'h23'
      }).formatToParts(new Date(nowMs));
      const hh = Number(parts.find((p) => p.type === 'hour')?.value);
      const mm = Number(parts.find((p) => p.type === 'minute')?.value);
      if (Number.isInteger(hh) && Number.isInteger(mm)) {
        curMin = (hh % 24) * 60 + mm;
      }
    } catch {}
  }
  if (curMin === null) {
    const off = Number(remSettings.tzOffsetMin);
    if (Number.isFinite(off)) {
      const localDate = new Date(nowMs - off * 60000);
      curMin = localDate.getUTCHours() * 60 + localDate.getUTCMinutes();
    } else {
      const d = new Date(nowMs);
      curMin = d.getHours() * 60 + d.getMinutes();
    }
  }
  if (startMin < endMin) {
    return curMin >= startMin && curMin < endMin;
  }
  return curMin >= startMin || curMin < endMin;
}

export function initPush(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS push_config(
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS push_subscriptions(
      endpoint TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      p256dh TEXT NOT NULL,
      auth TEXT NOT NULL,
      lang TEXT NOT NULL DEFAULT 'ru',
      user_agent TEXT NOT NULL DEFAULT '',
      updated_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_push_subs_user ON push_subscriptions(user_id);
    CREATE TABLE IF NOT EXISTS push_sent_log(
      dedup_key TEXT PRIMARY KEY,
      sent_at INTEGER NOT NULL
    );
  `);
}

export function getOrCreateVapidKeys(db) {
  const existing = db.prepare('SELECT value FROM push_config WHERE key=?').get('vapid');
  if (existing) {
    const parsed = safeJson(existing.value, null);
    if (parsed?.privateJwk && parsed?.publicJwk && parsed?.publicKey) {
      return parsed;
    }
  }
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const publicJwk = publicKey.export({ format: 'jwk' });
  const privateJwk = privateKey.export({ format: 'jwk' });
  const uncompressed = Buffer.concat([
    Buffer.from([0x04]),
    pad32(Buffer.from(publicJwk.x, 'base64url')),
    pad32(Buffer.from(publicJwk.y, 'base64url'))
  ]);
  const bundle = {
    publicKey: uncompressed.toString('base64url'),
    publicJwk,
    privateJwk
  };
  db.prepare(
    'INSERT INTO push_config(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value'
  ).run('vapid', JSON.stringify(bundle));
  return bundle;
}

export function isSafePushEndpoint(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim() || rawUrl.length > 2000) return false;
  let url;
  try {
    url = new URL(rawUrl.trim());
  } catch {
    return false;
  }
  if (url.protocol !== 'https:' || url.username || url.password || !url.hostname) return false;
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local')) return false;
  const ipVer = isIP(host);
  if (ipVer === 4) {
    const parts = host.split('.').map(Number);
    if (parts[0] === 0 || parts[0] === 10 || parts[0] === 127) return false;
    if (parts[0] === 169 && parts[1] === 254) return false;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return false;
    if (parts[0] === 192 && parts[1] === 168) return false;
  } else if (ipVer === 6) {
    if (host === '::' || host === '::1' || host.startsWith('fc') || host.startsWith('fd') || host.startsWith('fe80')) {
      return false;
    }
  }
  return true;
}

export function encryptPushPayload(plaintext, uaPublicB64u, authB64u) {
  const uaPublicBytes = Buffer.from(String(uaPublicB64u || ''), 'base64url');
  const authSecret = Buffer.from(String(authB64u || ''), 'base64url');
  if (uaPublicBytes.length !== 65 || uaPublicBytes[0] !== 0x04) {
    throw Object.assign(new Error('invalid_push_key'), { status: 400 });
  }
  if (authSecret.length !== 16) {
    throw Object.assign(new Error('invalid_push_auth'), { status: 400 });
  }
  const ecdh = createECDH('prime256v1');
  ecdh.generateKeys();
  const asPublicBytes = ecdh.getPublicKey();
  const ecdhSecret = ecdh.computeSecret(uaPublicBytes);

  const salt = randomBytes(16);
  const prkInfo = Buffer.concat([Buffer.from('WebPush: info\0'), uaPublicBytes, asPublicBytes]);
  const ikm = Buffer.from(hkdfSync('sha256', ecdhSecret, authSecret, prkInfo, 32));
  const cek = Buffer.from(hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: aes128gcm\0'), 16));
  const nonce = Buffer.from(hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: nonce\0'), 12));

  const bodyBytes = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(String(plaintext), 'utf8');
  const padded = Buffer.concat([bodyBytes, Buffer.from([0x02])]);
  const cipher = createCipheriv('aes-128-gcm', cek, nonce);
  const encrypted = Buffer.concat([cipher.update(padded), cipher.final()]);
  const tag = cipher.getAuthTag();

  const rs = Buffer.alloc(4);
  rs.writeUInt32BE(4096, 0);
  const header = Buffer.concat([salt, rs, Buffer.from([asPublicBytes.length]), asPublicBytes]);
  return Buffer.concat([header, encrypted, tag]);
}

export function buildVapidAuthHeader(endpoint, vapidKeys, subject = DEFAULT_SUBJECT) {
  const origin = new URL(endpoint).origin;
  const exp = Math.floor(Date.now() / 1000) + 12 * 3600;
  const headerB64 = Buffer.from(JSON.stringify({ typ: 'JWT', alg: 'ES256' })).toString('base64url');
  const payloadB64 = Buffer.from(JSON.stringify({ aud: origin, exp, sub: subject })).toString('base64url');
  const signingInput = `${headerB64}.${payloadB64}`;
  const privateKeyObj = createPrivateKey({ key: vapidKeys.privateJwk, format: 'jwk' });
  const sig = sign('sha256', Buffer.from(signingInput), {
    key: privateKeyObj,
    dsaEncoding: 'ieee-p1363'
  }).toString('base64url');
  return `vapid t=${signingInput}.${sig}, k=${vapidKeys.publicKey}`;
}

export function createPushService(db, { sender, subject = DEFAULT_SUBJECT, decryptText = null } = {}) {
  let cachedRawVapid = '';
  let cachedVapidKeys = null;
  function resolveCurrentVapidKeys() {
    const existing = db.prepare('SELECT value FROM push_config WHERE key=?').get('vapid');
    if (existing?.value) {
      if (existing.value === cachedRawVapid && cachedVapidKeys) return cachedVapidKeys;
      const parsed = safeJson(existing.value, null);
      if (parsed?.privateJwk && parsed?.publicJwk && parsed?.publicKey) {
        cachedRawVapid = existing.value;
        cachedVapidKeys = parsed;
        return parsed;
      }
    }
    const created = getOrCreateVapidKeys(db);
    cachedRawVapid = JSON.stringify(created);
    cachedVapidKeys = created;
    return created;
  }

  let cachedRawFcmSa = '';
  let cachedFcmSa = null;
  let cachedFcmOAuth = { token: '', expiresAt: 0, clientEmail: '' };

  function resolveFcmServiceAccount() {
    let rawEnc = '';
    try {
      rawEnc = String(db.prepare("SELECT value FROM platform_settings WHERE key='fcm_service_account_enc'").get()?.value || '').trim();
    } catch {}
    const rawSource = rawEnc || String(process.env.FCM_SERVICE_ACCOUNT_JSON || '').trim();
    if (!rawSource) {
      cachedRawFcmSa = '';
      cachedFcmSa = null;
      return null;
    }
    if (rawSource === cachedRawFcmSa && cachedFcmSa) return cachedFcmSa;
    let plain = rawSource;
    if (rawEnc && typeof decryptText === 'function') {
      try {
        plain = String(decryptText(rawEnc) || '');
      } catch {
        plain = '';
      }
    }
    const parsed = safeJson(plain, null);
    if (parsed && typeof parsed.project_id === 'string' && parsed.project_id.trim() &&
        typeof parsed.client_email === 'string' && parsed.client_email.trim() &&
        typeof parsed.private_key === 'string' && parsed.private_key.includes('PRIVATE KEY')) {
      cachedRawFcmSa = rawSource;
      cachedFcmSa = {
        project_id: parsed.project_id.trim(),
        private_key_id: typeof parsed.private_key_id === 'string' ? parsed.private_key_id.trim() : '',
        client_email: parsed.client_email.trim(),
        private_key: parsed.private_key,
        token_uri: String(parsed.token_uri || 'https://oauth2.googleapis.com/token').trim() || 'https://oauth2.googleapis.com/token'
      };
      return cachedFcmSa;
    }
    cachedRawFcmSa = '';
    cachedFcmSa = null;
    return null;
  }

  function buildFcmJwtAssertion(sa) {
    const nowSec = Math.floor(Date.now() / 1000);
    const hdrObj = { alg: 'RS256', typ: 'JWT' };
    if (sa.private_key_id) hdrObj.kid = sa.private_key_id;
    const hdr = Buffer.from(JSON.stringify(hdrObj)).toString('base64url');
    const clm = Buffer.from(JSON.stringify({
      iss: sa.client_email,
      scope: 'https://www.googleapis.com/auth/firebase.messaging',
      aud: sa.token_uri,
      iat: nowSec - 10,
      exp: nowSec + 3300
    })).toString('base64url');
    const signingInput = `${hdr}.${clm}`;
    const privKey = createPrivateKey(sa.private_key);
    const sig = sign('RSA-SHA256', Buffer.from(signingInput, 'utf8'), privKey).toString('base64url');
    return `${signingInput}.${sig}`;
  }

  async function getFcmAccessToken(sa) {
    const nowMs = Date.now();
    if (cachedFcmOAuth.token && cachedFcmOAuth.clientEmail === sa.client_email && cachedFcmOAuth.expiresAt - 120000 > nowMs) {
      return cachedFcmOAuth.token;
    }
    const assertion = buildFcmJwtAssertion(sa);
    const res = await fetch(sa.token_uri, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
        assertion
      }).toString(),
      signal: AbortSignal.timeout(10000)
    });
    if (!res.ok) throw new Error(`fcm_oauth_http_${res.status}`);
    const data = await res.json();
    const tok = String(data?.access_token || '').trim();
    if (!tok) throw new Error('fcm_oauth_empty_token');
    const ttlSec = Math.max(300, Math.min(3600, Number(data?.expires_in || 3300)));
    cachedFcmOAuth = { token: tok, expiresAt: nowMs + ttlSec * 1000, clientEmail: sa.client_email };
    return tok;
  }

  let timer = null;
  let sweepInFlight = false;

  const getGroupMemberUserIds = (groupId) => {
    if (!groupId) return [];
    const owner = db.prepare('SELECT owner_id FROM groups WHERE id=?').get(groupId)?.owner_id;
    const rows = db.prepare('SELECT DISTINCT user_id FROM memberships WHERE group_id=?').all(groupId);
    const ids = new Set();
    if (owner) ids.add(owner);
    for (const r of rows) {
      if (r.user_id) ids.add(r.user_id);
    }
    return [...ids];
  };

  async function deliverOne(sub, payloadObj) {
    if (!payloadObj) return false;
    if (String(sub?.endpoint || '').startsWith('fcm:')) {
      const fcmToken = String(sub.endpoint).slice(4).trim();
      const sa = resolveFcmServiceAccount();
      if (!fcmToken || !sa) return false;
      const fcmUrl = `https://fcm.googleapis.com/v1/projects/${encodeURIComponent(sa.project_id)}/messages:send`;
      const fcmBodyObj = {
        message: {
          token: fcmToken,
          android: {
            priority: 'high',
            ttl: '86400s'
          },
          data: {
            title: String(payloadObj.title || 'StepTogether'),
            body: String(payloadObj.body || ''),
            tag: String(payloadObj.tag || 'steptogether-msg'),
            ntf: String(payloadObj.ntf || ''),
            url: String(payloadObj.url || '/app/')
          }
        }
      };
      const rawBody = JSON.stringify(fcmBodyObj);
      try {
        let response;
        if (sender) {
          const assertion = buildFcmJwtAssertion(sa);
          const fcmHeaders = {
            Authorization: 'Bearer fcm-oauth2-token',
            'Content-Type': 'application/json'
          };
          response = await sender(fcmUrl, {
            method: 'POST',
            headers: fcmHeaders,
            body: rawBody,
            payload: payloadObj,
            fcmMessage: fcmBodyObj,
            fcmAssertion: assertion,
            subscription: sub
          });
        } else {
          const accessToken = await getFcmAccessToken(sa);
          response = await fetch(fcmUrl, {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${accessToken}`,
              'Content-Type': 'application/json'
            },
            body: rawBody,
            signal: AbortSignal.timeout(10000)
          });
        }
        const status = Number(response?.status ?? (response?.ok ? 200 : 500));
        if (status === 404 || status === 410) {
          try { db.prepare('DELETE FROM push_subscriptions WHERE endpoint=?').run(sub.endpoint); } catch {}
          return false;
        }
        if (status === 400 && typeof response?.text === 'function') {
          const errTxt = await response.text().catch(() => '');
          if (errTxt.includes('UNREGISTERED') || errTxt.includes('NotRegistered')) {
            try { db.prepare('DELETE FROM push_subscriptions WHERE endpoint=?').run(sub.endpoint); } catch {}
          }
          return false;
        }
        return status >= 200 && status < 300;
      } catch {
        return false;
      }
    }
    const vapidKeys = resolveCurrentVapidKeys();
    const rawPayload = JSON.stringify(payloadObj);
    const encrypted = encryptPushPayload(rawPayload, sub.p256dh, sub.auth);
    const authorization = buildVapidAuthHeader(sub.endpoint, vapidKeys, subject);
    const headers = {
      Authorization: authorization,
      'Content-Type': 'application/octet-stream',
      'Content-Encoding': 'aes128gcm',
      TTL: '86400',
      Urgency: 'high'
    };

    try {
      const response = sender
        ? await sender(sub.endpoint, {
            method: 'POST',
            headers,
            body: encrypted,
            payload: payloadObj,
            subscription: sub
          })
        : await fetch(sub.endpoint, {
            method: 'POST',
            headers,
            body: encrypted,
            signal: AbortSignal.timeout(10000)
          });

      const status = Number(response?.status ?? (response?.ok ? 201 : 500));
      if (status === 401 || status === 403 || status === 404 || status === 410) {
        try {
          db.prepare('DELETE FROM push_subscriptions WHERE endpoint=?').run(sub.endpoint);
        } catch {}
        return false;
      }
      return status >= 200 && status < 300;
    } catch {
      return false;
    }
  }

  function resolveUserPrefMeta(userId, fallbackLang = 'en') {
    if (!userId) return { lang: normalizeAppLang(fallbackLang, 'en'), autoTranslate: false, reminderSettings: null };
    try {
      const raw = db.prepare('SELECT value FROM preferences WHERE user_id=?').get(userId)?.value;
      const parsed = safeJson(raw, {});
      const appLang = normalizeAppLang(parsed?.appLang, '');
      const autoTranslate = CHAT_TRANSLATION_ENABLED && Boolean(parsed?.autoTranslate);
      const reminderSettings = parsed?.reminderSettings && typeof parsed.reminderSettings === 'object' ? parsed.reminderSettings : null;
      return { lang: appLang || normalizeAppLang(fallbackLang, 'en'), autoTranslate, reminderSettings };
    } catch {}
    return { lang: normalizeAppLang(fallbackLang, 'en'), autoTranslate: false, reminderSettings: null };
  }
  function resolveUserPrefLang(userId, fallbackLang = 'en') {
    return resolveUserPrefMeta(userId, fallbackLang).lang;
  }

  async function sendToUsers(userIds, buildPayloadForLang, sendOpts = {}) {
    const uniqueIds = [...new Set((userIds || []).filter(Boolean))];
    if (!uniqueIds.length) return { sent: 0, failed: 0, suppressedQuiet: 0, deliveredUserIds: [] };
    const placeholders = uniqueIds.map(() => '?').join(',');
    const subs = db
      .prepare(`SELECT endpoint,user_id,p256dh,auth,lang FROM push_subscriptions WHERE user_id IN (${placeholders})`)
      .all(...uniqueIds);
    if (!subs.length) return { sent: 0, failed: 0, suppressedQuiet: 0, deliveredUserIds: [] };

    const nowCheckMs = Number.isFinite(Number(sendOpts?.nowMs)) ? Number(sendOpts.nowMs) : Date.now();
    const bypassQuiet = Boolean(sendOpts?.bypassQuietHours);
    const metaByUser = new Map();
    for (const sub of subs) {
      if (!metaByUser.has(sub.user_id)) {
        metaByUser.set(sub.user_id, resolveUserPrefMeta(sub.user_id, sub.lang || 'en'));
      }
    }

    let suppressedQuiet = 0;
    const activeSubs = subs.filter((sub) => {
      if (bypassQuiet) return true;
      const meta = metaByUser.get(sub.user_id);
      if (meta && isUserInQuietHours(meta.reminderSettings, nowCheckMs)) {
        suppressedQuiet++;
        return false;
      }
      return true;
    });
    if (!activeSubs.length) return { sent: 0, failed: 0, suppressedQuiet, deliveredUserIds: [] };

    const results = await Promise.all(
      activeSubs.map(async (sub) => {
        const meta = metaByUser.get(sub.user_id) || { lang: normalizeAppLang(sub.lang, 'en'), autoTranslate: false };
        const payload = typeof buildPayloadForLang === 'function'
          ? await buildPayloadForLang(meta.lang, sub, meta.autoTranslate)
          : buildPayloadForLang;
        const ok = await deliverOne(sub, payload);
        return { ok, userId: sub.user_id };
      })
    );
    let sent = 0;
    let failed = 0;
    const deliveredUserSet = new Set();
    for (const item of results) {
      if (item.ok) {
        sent++;
        if (item.userId) deliveredUserSet.add(item.userId);
      } else {
        failed++;
      }
    }
    return { sent, failed, suppressedQuiet, deliveredUserIds: [...deliveredUserSet] };
  }

  async function notifyGroup(groupId, excludeUserId, buildPayloadForLang) {
    const userIds = getGroupMemberUserIds(groupId).filter((uid) => uid !== excludeUserId);
    if (!userIds.length) return { sent: 0, failed: 0, suppressedQuiet: 0, deliveredUserIds: [] };
    return sendToUsers(userIds, buildPayloadForLang);
  }

  async function runReminderSweep(nowMs = Date.now()) {
    if (sweepInFlight) return { sent: 0, failed: 0 };
    sweepInFlight = true;
    try {
      const subs = db.prepare('SELECT DISTINCT user_id FROM push_subscriptions').all();
      if (!subs.length) return { sent: 0, failed: 0 };

      const fromDate = formatDateLocal(new Date(nowMs - 24 * 3600 * 1000));
      const toDate = formatDateLocal(new Date(nowMs + 8 * 24 * 3600 * 1000));
      const events = db
        .prepare('SELECT * FROM events WHERE date>=? AND date<=? ORDER BY date,start')
        .all(fromDate, toDate);
      if (!events.length) {
        // Still run birthday sweep even on weeks without scheduled events!
      }

      const subscribedSet = new Set(subs.map((r) => r.user_id));
      const allGroups = db.prepare('SELECT id,owner_id,name FROM groups').all();
      const groupNames = new Map(allGroups.map((g) => [g.id, g.name]));
      const prefsCache = new Map();
      const getUserSweepPrefs = (uid) => {
        if (prefsCache.has(uid)) return prefsCache.get(uid);
        const raw = db.prepare('SELECT value FROM preferences WHERE user_id=?').get(uid)?.value;
        const parsed = safeJson(raw, {});
        const validLead = (n) => Number.isInteger(n) && n >= 1 && n <= 10080;
        const rem = parsed?.reminderSettings && typeof parsed.reminderSettings === 'object' ? parsed.reminderSettings : null;
        const leads = Array.isArray(rem?.leadMinutes)
          ? [...new Set(rem.leadMinutes.map((x) => Math.trunc(Number(x))).filter(validLead))].sort((a, b) => a - b)
          : [60, 1440];
        const info = { leads, rem, parsed };
        prefsCache.set(uid, info);
        return info;
      };

      const seenCheck = db.prepare('SELECT 1 FROM push_sent_log WHERE dedup_key=?');
      const seenInsert = db.prepare('INSERT OR IGNORE INTO push_sent_log(dedup_key,sent_at) VALUES(?,?)');

      let totalSent = 0;
      let totalFailed = 0;
      for (const ev of events) {
        const det = safeJson(ev.details, {});
        if (det.cancelled === true) continue;
        const [y, m, d] = String(ev.date || '').split('-').map(Number);
        const [hh, mm] = String(ev.start || '').split(':').map(Number);
        if (!y || !m || !d || !Number.isInteger(hh) || !Number.isInteger(mm)) continue;
        const startMs = new Date(y, m - 1, d, hh, mm, 0, 0).getTime();
        const diffMin = (startMs - nowMs) / 60000;
        if (!(diffMin > 0 && diffMin <= 10080)) continue;

        const targets = getGroupMemberUserIds(ev.group_id).filter((uid) => subscribedSet.has(uid));
        for (const uid of targets) {
          const { leads, rem } = getUserSweepPrefs(uid);
          if (isUserInQuietHours(rem, nowMs)) continue;
          const matched = leads.find((lead) => diffMin <= lead);
          if (!matched) continue;
          const dedupKey = `lead:${uid}:${ev.id}:${ev.date}_${ev.start}:${matched}`;
          if (seenCheck.get(dedupKey)) continue;
          seenInsert.run(dedupKey, nowMs);
          const gName = groupNames.get(ev.group_id) || '';
          const res = await sendToUsers([uid], async (lang, _sub, autoTr) => {
            const trTitle = autoTr ? await translateText(db, ev.title || '', lang) : (ev.title || '');
            return {
              title: `⏰ ${pushText(lang, 'reminderSoon')}${gName ? ' · ' + gName : ''}`,
              body: `${trTitle} · ${ev.date} ${ev.start}`,
              url: `/app/?ntf=${encodeURIComponent(`evt|${ev.id}|${ev.group_id}|${ev.date || ''}`)}`,
              ntf: `evt|${ev.id}|${ev.group_id}|${ev.date || ''}`,
              tag: `rem-${ev.id}-${matched}`
            };
          }, { nowMs });
          totalSent += res.sent;
          totalFailed += res.failed;
        }
      }

      // Automated Birthday Push Reminders (2 days before, 1 day before, and Today) respecting privacy toggles & quiet hours
      for (const g of allGroups) {
        const gName = g.name || '';
        const staffUids = new Set([
          g.owner_id,
          ...db.prepare("SELECT user_id FROM memberships WHERE group_id=? AND role='assistant'").all(g.id).map((r) => r.user_id)
        ].filter(Boolean));
        const memberUids = new Set(
          db.prepare("SELECT user_id FROM memberships WHERE group_id=? AND role IN ('parent','student')").all(g.id).map((r) => r.user_id).filter(Boolean)
        );
        const allGroupUids = new Set([...staffUids, ...memberUids]);

        const bdayCandidates = [];
        const seenCanon = new Set();
        for (const r of db.prepare("SELECT id,user_id,child,details FROM memberships WHERE group_id=? AND role='parent'").all(g.id)) {
          const d = safeJson(r.details, {});
          const canon = d.linkedFrom || r.id;
          if (seenCanon.has(canon) && d.linkedFrom) continue;
          seenCanon.add(canon);
          const bd = typeof d.birthDate === 'string' ? d.birthDate.trim() : '';
          if (!/^\d{4}-\d{2}-\d{2}$/.test(bd)) continue;
          if (!d.shareBirthday && !d.shareBirthdayGroup) continue;
          const nm = [d.lastName, d.firstName].filter(Boolean).join(' ').trim() || String(r.child || '').trim();
          if (!nm) continue;
          const familyParents = new Set(
            db.prepare("SELECT user_id,id,details FROM memberships WHERE group_id=? AND role='parent'").all(g.id)
              .filter((pr) => {
                const pd = safeJson(pr.details, {});
                return (pd.linkedFrom || pr.id) === canon;
              })
              .map((pr) => pr.user_id)
          );
          const childAcc = db.prepare('SELECT id FROM users WHERE email=?').get(`child-${d.sameChildOf || canon}@invite.local`);
          if (childAcc?.id) familyParents.add(childAcc.id);
          const recipients = d.shareBirthdayGroup ? [...allGroupUids] : [...staffUids];
          bdayCandidates.push({
            key: `child-${canon}`,
            name: nm,
            monthDay: bd.slice(5, 10),
            recipients: recipients.filter((uid) => subscribedSet.has(uid) && !familyParents.has(uid))
          });
        }

        if (g.owner_id) {
          const owP = getUserSweepPrefs(g.owner_id).parsed?.coachProfile || {};
          const owBd = typeof owP.birthDate === 'string' ? owP.birthDate.trim() : '';
          if (owP.shareBirthday === true && /^\d{4}-\d{2}-\d{2}$/.test(owBd)) {
            const owRow = db.prepare('SELECT name FROM users WHERE id=?').get(g.owner_id);
            const owName = [owP.lastName, owP.firstName].filter(Boolean).join(' ').trim() || owRow?.name || '';
            if (owName) {
              bdayCandidates.push({
                key: `coach-${g.owner_id}`,
                name: owName,
                monthDay: owBd.slice(5, 10),
                recipients: [...allGroupUids].filter((uid) => subscribedSet.has(uid) && uid !== g.owner_id)
              });
            }
          }
        }

        for (const am of db.prepare("SELECT DISTINCT u.id,u.name FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.group_id=? AND m.role='assistant'").all(g.id)) {
          const ap = getUserSweepPrefs(am.id).parsed?.assistantProfile || {};
          const aBd = typeof ap.birthDate === 'string' ? ap.birthDate.trim() : '';
          if (ap.shareBirthday === true && /^\d{4}-\d{2}-\d{2}$/.test(aBd)) {
            bdayCandidates.push({
              key: `assistant-${am.id}`,
              name: am.name,
              monthDay: aBd.slice(5, 10),
              recipients: [...allGroupUids].filter((uid) => subscribedSet.has(uid) && uid !== am.id)
            });
          }
        }

        for (const sm of db.prepare("SELECT DISTINCT u.id,u.name,u.email FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.group_id=? AND m.role='student'").all(g.id)) {
          if (/^child-([a-zA-Z0-9_-]+)@invite\.local$/.test(String(sm.email || ''))) continue;
          const sp = getUserSweepPrefs(sm.id).parsed?.studentProfile || {};
          const sBd = typeof sp.birthDate === 'string' ? sp.birthDate.trim() : '';
          if (sp.shareBirthday === true && /^\d{4}-\d{2}-\d{2}$/.test(sBd)) {
            const sName = [sp.lastName, sp.firstName].filter(Boolean).join(' ').trim() || sm.name;
            bdayCandidates.push({
              key: `student-${sm.id}`,
              name: sName,
              monthDay: sBd.slice(5, 10),
              recipients: [...allGroupUids].filter((uid) => subscribedSet.has(uid) && uid !== sm.id)
            });
          }
        }

        for (const cand of bdayCandidates) {
          for (const uid of cand.recipients) {
            const { rem } = getUserSweepPrefs(uid);
            if (isUserInQuietHours(rem, nowMs)) continue;
            const { dateIso, hour } = resolveUserLocalDateAndHour(rem, nowMs);
            if (hour < 8 || hour >= 21) continue;
            const diffDays = computeDaysUntilMonthDay(cand.monthDay, dateIso);
            if (diffDays !== 0 && diffDays !== 1 && diffDays !== 2) continue;
            const dedupKey = `bday:${uid}:${cand.key}:${dateIso}:d${diffDays}`;
            if (seenCheck.get(dedupKey)) continue;
            seenInsert.run(dedupKey, nowMs);
            const titleKey = diffDays === 0 ? 'bdayPushToday' : diffDays === 1 ? 'bdayPushTomorrow' : 'bdayPushIn2Days';
            const icon = diffDays === 0 ? '🎂 ' : diffDays === 1 ? '🎁 ' : '🗓 ';
            const res = await sendToUsers([uid], (lang) => ({
              title: `${icon}${pushText(lang, titleKey)}${gName ? ' · ' + gName : ''}`,
              body: cand.name,
              url: '/app/',
              ntf: 'home',
              tag: `bday-${cand.key}-d${diffDays}`
            }), { nowMs });
            totalSent += res.sent;
            totalFailed += res.failed;
          }
        }
      }

      try {
        db.prepare('DELETE FROM push_sent_log WHERE sent_at<?').run(nowMs - DEDUP_RETENTION_MS);
      } catch {}
      return { sent: totalSent, failed: totalFailed };
    } finally {
      sweepInFlight = false;
    }
  }

  return {
    getPublicKey() {
      return resolveCurrentVapidKeys().publicKey;
    },
    isFcmConfigured() {
      return Boolean(resolveFcmServiceAccount());
    },
    getFcmSummary() {
      const sa = resolveFcmServiceAccount();
      let fcmDeviceCount = 0;
      try {
        fcmDeviceCount = Number(db.prepare("SELECT COUNT(*) as c FROM push_subscriptions WHERE endpoint LIKE 'fcm:%'").get()?.c || 0);
      } catch {}
      return {
        configured: Boolean(sa),
        projectId: sa?.project_id || 'steptogether-7aaaa',
        clientEmail: sa?.client_email || '',
        fcmDeviceCount
      };
    },
    subscriptionCount(userId) {
      if (!userId) return 0;
      return Number(db.prepare('SELECT COUNT(*) as c FROM push_subscriptions WHERE user_id=?').get(userId)?.c || 0);
    },
    saveFcmSubscription(userId, { fcmToken, lang: rawLang, userAgent } = {}) {
      const cleanToken = typeof fcmToken === 'string' ? fcmToken.trim() : '';
      if (!userId || cleanToken.length < 20 || cleanToken.length > 4096 || /[\s\x00-\x1f\x7f]/.test(cleanToken)) {
        throw Object.assign(new Error('invalid_fcm_token'), { status: 400 });
      }
      const endpoint = `fcm:${cleanToken}`;
      const lang = normalizeAppLang(rawLang, '') || resolveUserPrefLang(userId, 'en');
      const ua = typeof userAgent === 'string' ? userAgent.trim().slice(0, 200) : '';
      db.prepare(
        `INSERT INTO push_subscriptions(endpoint,user_id,p256dh,auth,lang,user_agent,updated_at)
         VALUES(?,?,?,?,?,?,?)
         ON CONFLICT(endpoint) DO UPDATE SET
           user_id=excluded.user_id,
           lang=excluded.lang,
           user_agent=excluded.user_agent,
           updated_at=excluded.updated_at`
      ).run(endpoint, userId, 'fcm', 'fcm', lang, ua, Date.now());
    },
    saveSubscription(userId, sub) {
      if (!userId || !sub || !isSafePushEndpoint(sub.endpoint)) {
        throw Object.assign(new Error('invalid_push_subscription'), { status: 400 });
      }
      const p256dh = typeof sub.keys?.p256dh === 'string' ? sub.keys.p256dh.trim() : '';
      const auth = typeof sub.keys?.auth === 'string' ? sub.keys.auth.trim() : '';
      const pkBytes = Buffer.from(p256dh, 'base64url');
      const authBytes = Buffer.from(auth, 'base64url');
      if (pkBytes.length !== 65 || pkBytes[0] !== 0x04 || authBytes.length !== 16) {
        throw Object.assign(new Error('invalid_push_keys'), { status: 400 });
      }
      const lang = normalizeAppLang(sub.lang, '') || resolveUserPrefLang(userId, 'en');
      const ua = typeof sub.userAgent === 'string' ? sub.userAgent.trim().slice(0, 200) : '';
      db.prepare(
        `INSERT INTO push_subscriptions(endpoint,user_id,p256dh,auth,lang,user_agent,updated_at)
         VALUES(?,?,?,?,?,?,?)
         ON CONFLICT(endpoint) DO UPDATE SET
           user_id=excluded.user_id,
           p256dh=excluded.p256dh,
           auth=excluded.auth,
           lang=excluded.lang,
           user_agent=excluded.user_agent,
           updated_at=excluded.updated_at`
      ).run(sub.endpoint.trim(), userId, p256dh, auth, lang, ua, Date.now());
    },
    updateUserLang(userId, rawLang) {
      const clean = normalizeAppLang(rawLang, '');
      if (!userId || !clean) return;
      try {
        db.prepare('UPDATE push_subscriptions SET lang=?,updated_at=? WHERE user_id=?').run(clean, Date.now(), userId);
      } catch {}
    },
    removeSubscription(userId, { endpoint, all } = {}) {
      if (!userId) return;
      if (all) {
        db.prepare('DELETE FROM push_subscriptions WHERE user_id=?').run(userId);
      } else if (typeof endpoint === 'string' && endpoint.trim()) {
        db.prepare('DELETE FROM push_subscriptions WHERE user_id=? AND endpoint=?').run(userId, endpoint.trim());
      }
    },
    sendToUsers,
    notifyGroup,
    getGroupMemberUserIds,
    runReminderSweep,
    startScheduler() {
      if (timer) return;
      timer = setInterval(() => {
        runReminderSweep().catch(() => {});
      }, 60000);
      if (typeof timer.unref === 'function') timer.unref();
    },
    stopScheduler() {
      if (timer) {
        clearInterval(timer);
        timer = null;
      }
    }
  };
}

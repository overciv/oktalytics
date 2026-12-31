// Lightweight i18n: the English UI text is the key. Static and dynamically inserted text nodes (and a few
// attributes) are translated by a MutationObserver, so pages need no per-string markup.
// Languages: en, it, es, fr, de. Missing entries fall back to English. Server-generated alert messages
// (API payloads) are not translated.
(function () {
  const LANGS = { en: 'English', it: 'Italiano', es: 'Español', fr: 'Français', de: 'Deutsch' };
  const LOCALES = { en: 'en-US', it: 'it-IT', es: 'es-ES', fr: 'fr-FR', de: 'de-DE' };
  const KEY = 'okt.lang';
  // [it, es, fr, de]
  const D = {
    'Authentication': ['Autenticazione', 'Autenticación', 'Authentification', 'Authentifizierung'],
    'SKU usage': ['Uso SKU', 'Uso de SKU', 'Utilisation des SKU', 'SKU-Nutzung'],
    'Entitlements': ['Licenze acquistate', 'Licencias', 'Droits', 'Berechtigungen'],
    'Logout': ['Esci', 'Salir', 'Déconnexion', 'Abmelden'],
    'admin': ['admin', 'admin', 'admin', 'Admin'],
    'read-only': ['sola lettura', 'solo lectura', 'lecture seule', 'nur Lesen'],
    'Theme: auto': ['Tema: automatico', 'Tema: automático', 'Thème : auto', 'Design: automatisch'],
    'Theme: light': ['Tema: chiaro', 'Tema: claro', 'Thème : clair', 'Design: hell'],
    'Theme: dark': ['Tema: scuro', 'Tema: oscuro', 'Thème : sombre', 'Design: dunkel'],
    'Settings': ['Impostazioni', 'Ajustes', 'Paramètres', 'Einstellungen'],
    'Maintenance': ['Manutenzione', 'Mantenimiento', 'Maintenance', 'Wartung'],
    'Reset the collection cursor? The next run re-collects the whole window; stored history is kept.': ['Reimpostare il cursore di raccolta? La prossima esecuzione raccoglie di nuovo l’intera finestra; lo storico resta.', '¿Restablecer el cursor de recopilación? La próxima ejecución recopila de nuevo toda la ventana; el historial se conserva.', 'Réinitialiser le curseur de collecte ? La prochaine exécution recollecte toute la fenêtre ; l’historique est conservé.', 'Sammel-Cursor zurücksetzen? Der nächste Lauf sammelt das ganze Fenster neu; der Verlauf bleibt erhalten.'],
    'Re-collection started': ['Raccolta riavviata', 'Recopilación iniciada', 'Recollecte lancée', 'Neusammlung gestartet'],
    'Read-only view of the effective configuration (secrets are never shown). Values come from the environment (.env); change them there and restart. Moving them to the database for a multi-tenant setup is a possible future step.': ['Vista in sola lettura della configurazione effettiva (i segreti non vengono mai mostrati). I valori arrivano dall’ambiente (.env): modificali lì e riavvia. Spostarli nel database per un’installazione multi-tenant è un possibile passo futuro.', 'Vista de solo lectura de la configuración efectiva (los secretos nunca se muestran). Los valores vienen del entorno (.env): cámbialos allí y reinicia. Moverlos a la base de datos para un entorno multi-tenant es un posible paso futuro.', 'Vue en lecture seule de la configuration effective (les secrets ne sont jamais affichés). Les valeurs viennent de l’environnement (.env) : modifiez-les là et redémarrez. Les déplacer en base pour du multi-tenant est une étape possible.', 'Schreibgeschützte Ansicht der wirksamen Konfiguration (Geheimnisse werden nie angezeigt). Die Werte stammen aus der Umgebung (.env); dort ändern und neu starten. Eine Verlagerung in die Datenbank für Multi-Tenant ist ein möglicher späterer Schritt.'],
    'Resets the collection cursor: the next run re-collects the whole backfill window from the System Log. Stored history is kept. This can take several minutes and uses Okta API quota.': ['Reimposta il cursore di raccolta: la prossima esecuzione raccoglie di nuovo l’intera finestra dal System Log. Lo storico resta. Può richiedere diversi minuti e consuma quota API Okta.', 'Restablece el cursor de recopilación: la próxima ejecución recopila de nuevo toda la ventana del System Log. El historial se conserva. Puede tardar varios minutos y consume cuota de la API de Okta.', 'Réinitialise le curseur de collecte : la prochaine exécution recollecte toute la fenêtre du System Log. L’historique est conservé. Cela peut prendre plusieurs minutes et consomme du quota API Okta.', 'Setzt den Sammel-Cursor zurück: Der nächste Lauf sammelt das gesamte Fenster aus dem System Log neu. Der Verlauf bleibt erhalten. Das kann einige Minuten dauern und verbraucht Okta-API-Kontingent.'],
    'Usage over time': ['Utilizzo nel tempo', 'Uso a lo largo del tiempo', 'Utilisation dans le temps', 'Nutzung im Zeitverlauf'],
    'Usage': ['Utilizzo', 'Uso', 'Utilisation', 'Nutzung'],
    'over': ['oltre', 'por encima', 'de dépassement', 'darüber'],
    'used': ['usato', 'usado', 'utilisé', 'verwendet'],
    'apps': ['app', 'apps', 'apps', 'Apps'],
    'Unlimited': ['Illimitato', 'Ilimitado', 'Illimité', 'Unbegrenzt'],
    'unlimited apps': ['app illimitate', 'apps ilimitadas', 'apps illimitées', 'unbegrenzte Apps'],
    '{n} app limit': ['limite {n} app', 'límite de {n} apps', 'limite de {n} apps', 'Limit {n} Apps'],
    '1 app': ['1 app', '1 app', '1 app', '1 App'],
    '1 app limit': ['limite 1 app', 'límite de 1 app', 'limite de 1 app', 'Limit 1 App'],
    '{n} apps': ['{n} app', '{n} apps', '{n} apps', '{n} Apps'],
    '{n} user(s) above the app limit': ['{n} utente/i sopra il limite di app', '{n} usuario(s) por encima del límite de apps', '{n} utilisateur(s) au-dessus de la limite d’apps', '{n} Benutzer über dem App-Limit'],
    'not set': ['non impostato', 'sin definir', 'non défini', 'nicht gesetzt'],
    'permanent': ['permanente', 'permanente', 'permanent', 'dauerhaft'],
    'Includes': ['Include', 'Incluye', 'Inclut', 'Enthält'],
    'Limit': ['Limite', 'Límite', 'Limite', 'Limit'],
    'Not entitled': ['Non incluso nel contratto', 'Sin derecho contratado', 'Non souscrit', 'Nicht lizenziert'],
    '{n} flows': ['{n} flow', '{n} flujos', '{n} flows', '{n} Flows'],
    'History builds up one point per collection day.': ['Lo storico si costruisce con un punto per ogni giorno di raccolta.', 'El historial se forma con un punto por cada día de recopilación.', 'L’historique se construit avec un point par jour de collecte.', 'Der Verlauf wächst um einen Punkt pro Erfassungstag.'],
    'Rate limit share (%)': ['Quota del rate limit (%)', 'Cuota del rate limit (%)', 'Part du rate limit (%)', 'Anteil am Rate Limit (%)'],
    'Legacy SKUs': ['SKU legacy', 'SKU heredados', 'SKU historiques', 'Legacy-SKUs'],
    'Covered by {name}': ['Coperto da {name}', 'Cubierto por {name}', 'Couvert par {name}', 'Abgedeckt durch {name}'],
    'Contract year (rolling)': ['Anno contrattuale (mobile)', 'Año de contrato (móvil)', 'Année contractuelle (glissante)', 'Vertragsjahr (rollierend)'],
    'already configured, duplicate skipped': ['già configurata, duplicato ignorato', 'ya configurada, duplicado omitido', 'déjà configurée, doublon ignoré', 'bereits konfiguriert, Duplikat übersprungen'],
    'Warning': ['Attenzione', 'Aviso', 'Avertissement', 'Warnung'],
    'Language': ['Lingua', 'Idioma', 'Langue', 'Sprache'],
    'Error': ['Errore', 'Error', 'Erreur', 'Fehler'],
    'Note': ['Nota', 'Nota', 'Note', 'Hinweis'],
    'Alert': ['Allarme', 'Alerta', 'Alerte', 'Alarm'],
    'Check': ['Controlla', 'Revisa', 'Vérifier', 'Prüfen'],
    'Read-only': ['Sola lettura', 'Solo lectura', 'Lecture seule', 'Nur Lesen'],

    // Dashboard
    'Refresh': ['Aggiorna', 'Actualizar', 'Actualiser', 'Aktualisieren'],
    'for latest.': ['per i dati più recenti.', 'para ver lo último.', 'pour les dernières données.', 'für aktuelle Daten.'],
    '—': ['—', '—', '—', '—'],
    'success': ['riuscita', 'correcta', 'réussie', 'erfolgreich'],
    'failed': ['fallita', 'fallida', 'échouée', 'fehlgeschlagen'],
    'partial': ['parziale', 'parcial', 'partielle', 'teilweise'],
    'running': ['in corso', 'en curso', 'en cours', 'läuft'],
    'Monitor Your Identity Health': ['Monitora la salute delle identità', 'Supervisa la salud de tus identidades', 'Surveillez la santé de vos identités', 'Überwachen Sie Ihre Identitätsgesundheit'],
    'Real-time insights into authentication patterns, security metrics, and user behavior across your Okta tenant': ['Informazioni sui modelli di autenticazione, metriche di sicurezza e comportamento degli utenti nel tuo tenant Okta', 'Información sobre patrones de autenticación, métricas de seguridad y comportamiento de usuarios en tu tenant de Okta', "Analyses des schémas d'authentification, des métriques de sécurité et du comportement des utilisateurs dans votre tenant Okta", 'Einblicke in Authentifizierungsmuster, Sicherheitskennzahlen und Nutzerverhalten in Ihrem Okta-Tenant'],
    'All Apps': ['Tutte le app', 'Todas las apps', 'Toutes les apps', 'Alle Apps'],
    'Refresh Data': ['Aggiorna dati', 'Actualizar datos', 'Actualiser', 'Daten aktualisieren'],
    'Reset & Re-collect': ['Reset e raccolta', 'Restablecer y recopilar', 'Réinitialiser et recollecter', 'Zurücksetzen & neu sammeln'],
    'Expand All': ['Espandi tutto', 'Expandir todo', 'Tout développer', 'Alle aufklappen'],
    'Fold All': ['Comprimi tutto', 'Contraer todo', 'Tout réduire', 'Alle zuklappen'],
    'Hide Charts': ['Nascondi grafici', 'Ocultar gráficos', 'Masquer les graphiques', 'Diagramme ausblenden'],
    'Show Charts': ['Mostra grafici', 'Mostrar gráficos', 'Afficher les graphiques', 'Diagramme anzeigen'],
    'Daily': ['Giornaliero', 'Diario', 'Quotidien', 'Täglich'],
    'Monthly': ['Mensile', 'Mensual', 'Mensuel', 'Monatlich'],
    'Export CSV': ['Esporta CSV', 'Exportar CSV', 'Exporter CSV', 'CSV exportieren'],
    'Overview': ['Panoramica', 'Resumen', 'Aperçu', 'Übersicht'],
    'FastPass': ['FastPass', 'FastPass', 'FastPass', 'FastPass'],
    'Biometrics': ['Biometria', 'Biometría', 'Biométrie', 'Biometrie'],
    'Email': ['Email', 'Correo', 'E-mail', 'E-Mail'],
    'M2M tokens': ['Token M2M', 'Tokens M2M', 'Jetons M2M', 'M2M-Tokens'],
    'All': ['Tutto', 'Todo', 'Tout', 'Alle'],
    'Processing Authentication Logs': ['Elaborazione dei log di autenticazione', 'Procesando registros de autenticación', "Traitement des journaux d'authentification", 'Authentifizierungsprotokolle werden verarbeitet'],
    'Logs Processed': ['Log elaborati', 'Registros procesados', 'Journaux traités', 'Verarbeitete Protokolle'],
    'Pages Fetched': ['Pagine lette', 'Páginas obtenidas', 'Pages récupérées', 'Abgerufene Seiten'],
    'Elapsed Time': ['Tempo trascorso', 'Tiempo transcurrido', 'Temps écoulé', 'Verstrichene Zeit'],
    'This may take several minutes for large datasets. The page will update automatically when complete.': ['Può richiedere diversi minuti per grandi volumi. La pagina si aggiorna automaticamente al termine.', 'Puede tardar varios minutos con grandes volúmenes. La página se actualizará automáticamente al terminar.', 'Cela peut prendre plusieurs minutes pour de gros volumes. La page se met à jour automatiquement.', 'Bei großen Datenmengen kann das einige Minuten dauern. Die Seite aktualisiert sich automatisch.'],
    'Authentication Overview': ['Panoramica autenticazione', 'Resumen de autenticación', "Aperçu de l'authentification", 'Authentifizierung – Übersicht'],
    'Daily activity': ['Attività giornaliera', 'Actividad diaria', 'Activité quotidienne', 'Tägliche Aktivität'],
    'Less': ['Meno', 'Menos', 'Moins', 'Weniger'],
    'More': ['Più', 'Más', 'Plus', 'Mehr'],
    'Total': ['Totale', 'Total', 'Total', 'Gesamt'],
    'Daily average': ['Media giornaliera', 'Promedio diario', 'Moyenne quotidienne', 'Tagesdurchschnitt'],
    'Peak day': ['Giorno di picco', 'Día pico', 'Jour de pointe', 'Spitzentag'],
    'days': ['giorni', 'días', 'jours', 'Tage'],
    'Unique Users': ['Utenti unici', 'Usuarios únicos', 'Utilisateurs uniques', 'Eindeutige Nutzer'],
    'authenticated in 31 days': ['autenticati in 31 giorni', 'autenticados en 31 días', 'authentifiés en 31 jours', 'in 31 Tagen authentifiziert'],
    'Successful Logins': ['Accessi riusciti', 'Inicios de sesión correctos', 'Connexions réussies', 'Erfolgreiche Anmeldungen'],
    'total sessions': ['sessioni totali', 'sesiones totales', 'sessions totales', 'Sitzungen gesamt'],
    'Failed Passwords': ['Password errate', 'Contraseñas fallidas', 'Mots de passe échoués', 'Fehlgeschlagene Passwörter'],
    'invalid credentials': ['credenziali non valide', 'credenciales no válidas', 'identifiants invalides', 'ungültige Anmeldedaten'],
    'Failed MFA': ['MFA fallita', 'MFA fallida', 'MFA échouée', 'MFA fehlgeschlagen'],
    'second factor failures': ['errori del secondo fattore', 'fallos del segundo factor', 'échecs du second facteur', 'Fehler beim zweiten Faktor'],
    'Login Abandonments': ['Accessi abbandonati', 'Inicios abandonados', 'Connexions abandonnées', 'Anmeldeabbrüche'],
    'dropped at password step': ['abbandonati al passo password', 'abandonados en la contraseña', 'abandonnées à la saisie du mot de passe', 'beim Passwortschritt abgebrochen'],
    'MFA Abandonments': ['MFA abbandonate', 'MFA abandonadas', 'MFA abandonnées', 'MFA-Abbrüche'],
    'users abandoned': ['utenti che hanno abbandonato', 'usuarios que abandonaron', 'utilisateurs ayant abandonné', 'Nutzer haben abgebrochen'],
    'Inactive Users': ['Utenti inattivi', 'Usuarios inactivos', 'Utilisateurs inactifs', 'Inaktive Nutzer'],
    'inactive 90+ days': ['inattivi da 90+ giorni', 'inactivos 90+ días', 'inactifs depuis 90+ jours', 'seit 90+ Tagen inaktiv'],
    'Auth Time': ['Tempo di auth.', 'Tiempo de auth.', "Temps d'auth.", 'Auth-Dauer'],
    'avg seconds': ['secondi medi', 'segundos promedio', 'secondes moy.', 'Ø Sekunden'],
    'Daily Unique Users Trend': ['Utenti unici giornalieri', 'Usuarios únicos diarios', 'Utilisateurs uniques par jour', 'Eindeutige Nutzer pro Tag'],
    'Daily Successful Logins Trend': ['Accessi riusciti giornalieri', 'Inicios correctos diarios', 'Connexions réussies par jour', 'Erfolgreiche Anmeldungen pro Tag'],
    'Daily Failed Password Attempts Trend': ['Password errate giornaliere', 'Contraseñas fallidas diarias', 'Mots de passe échoués par jour', 'Fehlgeschlagene Passwörter pro Tag'],
    'Daily Failed MFA Validations Trend': ['MFA fallite giornaliere', 'MFA fallidas diarias', 'MFA échouées par jour', 'Fehlgeschlagene MFA pro Tag'],
    'Daily Login Abandonment Trend': ['Accessi abbandonati giornalieri', 'Inicios abandonados diarios', 'Connexions abandonnées par jour', 'Anmeldeabbrüche pro Tag'],
    'Daily MFA Abandonment Trend': ['MFA abbandonate giornaliere', 'MFA abandonadas diarias', 'MFA abandonnées par jour', 'MFA-Abbrüche pro Tag'],
    'Daily Average Authentication Time Trend': ['Tempo medio di autenticazione giornaliero', 'Tiempo medio de autenticación diario', "Temps moyen d'authentification par jour", 'Ø Authentifizierungsdauer pro Tag'],
    'FastPass Metrics': ['Metriche FastPass', 'Métricas de FastPass', 'Métriques FastPass', 'FastPass-Kennzahlen'],
    'FastPass Enrollments': ['Registrazioni FastPass', 'Inscripciones FastPass', 'Inscriptions FastPass', 'FastPass-Registrierungen'],
    'total enrollments (31 days)': ['registrazioni totali (31 giorni)', 'inscripciones totales (31 días)', 'inscriptions totales (31 jours)', 'Registrierungen gesamt (31 Tage)'],
    'Users Using FastPass': ['Utenti con FastPass', 'Usuarios con FastPass', 'Utilisateurs FastPass', 'FastPass-Nutzer'],
    'unique users': ['utenti unici', 'usuarios únicos', 'utilisateurs uniques', 'eindeutige Nutzer'],
    'Devices Using FastPass': ['Dispositivi con FastPass', 'Dispositivos con FastPass', 'Appareils FastPass', 'FastPass-Geräte'],
    'unique devices': ['dispositivi unici', 'dispositivos únicos', 'appareils uniques', 'eindeutige Geräte'],
    'FastPass Authentications': ['Autenticazioni FastPass', 'Autenticaciones FastPass', 'Authentifications FastPass', 'FastPass-Authentifizierungen'],
    'total authentications': ['autenticazioni totali', 'autenticaciones totales', 'authentifications totales', 'Authentifizierungen gesamt'],
    'Daily FastPass Enrollments Trend': ['Registrazioni FastPass giornaliere', 'Inscripciones FastPass diarias', 'Inscriptions FastPass par jour', 'FastPass-Registrierungen pro Tag'],
    'Daily Unique FastPass Users Trend': ['Utenti FastPass unici giornalieri', 'Usuarios FastPass únicos diarios', 'Utilisateurs FastPass uniques par jour', 'Eindeutige FastPass-Nutzer pro Tag'],
    'Daily Unique FastPass Devices Trend': ['Dispositivi FastPass unici giornalieri', 'Dispositivos FastPass únicos diarios', 'Appareils FastPass uniques par jour', 'Eindeutige FastPass-Geräte pro Tag'],
    'Biometric Usage': ['Uso biometrico', 'Uso biométrico', 'Usage biométrique', 'Biometrische Nutzung'],
    'Biometric Authentication': ['Autenticazione biometrica', 'Autenticación biométrica', 'Authentification biométrique', 'Biometrische Authentifizierung'],
    'users with biometric verification': ['utenti con verifica biometrica', 'usuarios con verificación biométrica', 'utilisateurs avec vérification biométrique', 'Nutzer mit biometrischer Prüfung'],
    'Biometric Adoption Rate': ['Tasso di adozione biometrica', 'Tasa de adopción biométrica', "Taux d'adoption biométrique", 'Biometrische Akzeptanzrate'],
    '% of FastPass users': ['% degli utenti FastPass', '% de usuarios FastPass', "% d'utilisateurs FastPass", '% der FastPass-Nutzer'],
    'Daily Biometric Users Trend': ['Utenti biometrici giornalieri', 'Usuarios biométricos diarios', 'Utilisateurs biométriques par jour', 'Biometrie-Nutzer pro Tag'],
    'Email Delivery': ['Consegna email', 'Entrega de correo', "Remise des e-mails", 'E-Mail-Zustellung'],
    'Emails Delivered': ['Email consegnate', 'Correos entregados', 'E-mails remis', 'Zugestellte E-Mails'],
    'successful deliveries': ['consegne riuscite', 'entregas correctas', 'remises réussies', 'erfolgreiche Zustellungen'],
    'Emails Not Delivered': ['Email non consegnate', 'Correos no entregados', 'E-mails non remis', 'Nicht zugestellte E-Mails'],
    'failed deliveries': ['consegne fallite', 'entregas fallidas', 'remises échouées', 'fehlgeschlagene Zustellungen'],
    'Dropped Emails': ['Email scartate', 'Correos descartados', 'E-mails abandonnés', 'Verworfene E-Mails'],
    'dropped by provider': ['scartate dal provider', 'descartados por el proveedor', 'abandonnés par le fournisseur', 'vom Anbieter verworfen'],
    'Bounced Emails': ['Email rimbalzate', 'Correos rebotados', 'E-mails rejetés', 'Zurückgewiesene E-Mails'],
    'bounced addresses': ['indirizzi respinti', 'direcciones rebotadas', 'adresses rejetées', 'zurückgewiesene Adressen'],
    'Spam Reported': ['Segnalate come spam', 'Marcados como spam', 'Signalés comme spam', 'Als Spam gemeldet'],
    'spam reporting addresses': ['indirizzi che segnalano spam', 'direcciones que reportan spam', 'adresses signalant du spam', 'Adressen mit Spam-Meldung'],
    'Unsubscribed': ['Disiscritti', 'Dados de baja', 'Désabonnés', 'Abgemeldet'],
    'unsubscribed addresses': ['indirizzi disiscritti', 'direcciones dadas de baja', 'adresses désabonnées', 'abgemeldete Adressen'],
    'Delivery Success Rate': ['Tasso di consegna', 'Tasa de entrega', 'Taux de remise', 'Zustellrate'],
    '% of total emails': ['% delle email totali', '% de los correos', "% du total des e-mails", '% aller E-Mails'],
    'Daily Email Delivery Success vs Failure': ['Consegne email: successi vs errori', 'Entrega de correo: éxito vs fallo', 'Remise des e-mails : succès vs échecs', 'E-Mail-Zustellung: Erfolg vs. Fehler'],
    'Daily Email Failure Breakdown': ['Dettaglio errori email giornalieri', 'Desglose de fallos de correo', "Détail des échecs d'e-mail", 'Aufschlüsselung der E-Mail-Fehler'],
    'M2M Token Usage': ['Uso token M2M', 'Uso de tokens M2M', 'Utilisation des jetons M2M', 'M2M-Token-Nutzung'],
    'Total M2M Tokens': ['Token M2M totali', 'Tokens M2M totales', 'Jetons M2M totaux', 'M2M-Tokens gesamt'],
    'client credentials grants (31 days)': ['grant client credentials (31 giorni)', 'concesiones client credentials (31 días)', 'octrois client credentials (31 jours)', 'Client-Credentials-Grants (31 Tage)'],
    'M2M Token Grants Over Time': ['Grant token M2M nel tempo', 'Concesiones de tokens M2M en el tiempo', 'Octrois de jetons M2M dans le temps', 'M2M-Token-Grants im Zeitverlauf'],
    'Last updated:': ['Ultimo aggiornamento:', 'Última actualización:', 'Dernière mise à jour :', 'Zuletzt aktualisiert:'],
    'Logs processed:': ['Log elaborati:', 'Registros procesados:', 'Journaux traités :', 'Verarbeitete Protokolle:'],
    'Loading...': ['Caricamento...', 'Cargando...', 'Chargement...', 'Lädt...'],

    // SKU usage
    'Consumption against the purchased quantities you configured under Entitlements. Numbers are estimates built from your own Okta data and may differ from Okta\'s official activation reporting. Customer Identity (OCI) SKUs are measured as annual MAU over the contract year and projected to the end of the term.': ['Consumo rispetto alle quantità acquistate configurate in "Licenze acquistate". I numeri sono stime costruite dai tuoi dati Okta e possono differire dai report ufficiali Okta. Le SKU Customer Identity (OCI) sono misurate come MAU annuali sull\'anno contrattuale e proiettate a fine contratto.', 'Consumo frente a las cantidades adquiridas configuradas en "Licencias". Las cifras son estimaciones basadas en tus datos de Okta y pueden diferir de los informes oficiales de Okta. Las SKU de Customer Identity (OCI) se miden como MAU anual durante el año de contrato y se proyectan al final del plazo.', 'Consommation par rapport aux quantités achetées configurées dans « Droits ». Les chiffres sont des estimations issues de vos données Okta et peuvent différer des rapports officiels d\'Okta. Les SKU Customer Identity (OCI) sont mesurées en MAU annuel sur l\'année contractuelle et projetées à la fin du terme.', 'Verbrauch im Vergleich zu den unter „Berechtigungen“ konfigurierten Mengen. Die Zahlen sind Schätzungen aus Ihren Okta-Daten und können von Okta-Berichten abweichen. Customer-Identity-SKUs (OCI) werden als jährliche MAU über das Vertragsjahr gemessen und bis zum Laufzeitende hochgerechnet.'],
    'Customer Identity (OCI)': ['Customer Identity (OCI)', 'Customer Identity (OCI)', 'Customer Identity (OCI)', 'Customer Identity (OCI)'],
    'Workforce (WIC)': ['Workforce (WIC)', 'Workforce (WIC)', 'Workforce (WIC)', 'Workforce (WIC)'],
    'Governance (OIG)': ['Governance (OIG)', 'Governance (OIG)', 'Gouvernance (OIG)', 'Governance (OIG)'],
    'AI Agents (O4AA)': ['Agenti IA (O4AA)', 'Agentes de IA (O4AA)', 'Agents IA (O4AA)', 'KI-Agenten (O4AA)'],
    'Privileged Access (OPA)': ['Accesso privilegiato (OPA)', 'Acceso privilegiado (OPA)', 'Accès privilégié (OPA)', 'Privilegierter Zugriff (OPA)'],
    'Suites': ['Suite', 'Suites', 'Suites', 'Suiten'],
    'Platform': ['Piattaforma', 'Plataforma', 'Plateforme', 'Plattform'],
    'Collect now': ['Raccogli ora', 'Recopilar ahora', 'Collecter maintenant', 'Jetzt sammeln'],
    'Collecting…': ['Raccolta in corso…', 'Recopilando…', 'Collecte en cours…', 'Wird gesammelt…'],
    'No collection has run yet': ['Nessuna raccolta eseguita', 'Aún no se ha ejecutado ninguna recopilación', "Aucune collecte n'a encore eu lieu", 'Noch keine Sammlung ausgeführt'],
    'Collection finished': ['Raccolta completata', 'Recopilación terminada', 'Collecte terminée', 'Sammlung abgeschlossen'],
    'Within entitlement': ['Entro il limite', 'Dentro del límite', 'Dans la limite', 'Innerhalb des Limits'],
    'Attention': ['Attenzione', 'Atención', 'Attention', 'Achtung'],
    'Over entitlement': ['Oltre il limite', 'Sobre el límite', 'Limite dépassée', 'Limit überschritten'],
    'No data': ['Nessun dato', 'Sin datos', 'Aucune donnée', 'Keine Daten'],
    'Not configured': ['Non configurata', 'No configurada', 'Non configurée', 'Nicht konfiguriert'],
    'Measured': ['Misurato', 'Medido', 'Mesuré', 'Gemessen'],
    'estimate': ['stima', 'estimación', 'estimation', 'Schätzung'],
    'annual': ['annuale', 'anual', 'annuel', 'jährlich'],
    'point in time': ['puntuale', 'puntual', 'instantané', 'Stichtag'],
    'not set': ['non impostato', 'sin definir', 'non défini', 'nicht gesetzt'],
    'How it is measured': ['Come viene misurato', 'Cómo se mide', 'Mode de mesure', 'So wird gemessen'],
    'Usage vs entitlement': ['Uso vs licenze', 'Uso vs licencias', 'Utilisation vs droits', 'Nutzung vs. Berechtigung'],
    'Consumed so far': ['Consumato finora', 'Consumido hasta ahora', 'Consommé à ce jour', 'Bisher verbraucht'],
    'Average per month': ['Media mensile', 'Promedio mensual', 'Moyenne mensuelle', 'Ø pro Monat'],
    'from complete months': ['dai mesi completi', 'de meses completos', 'des mois complets', 'aus vollständigen Monaten'],
    'Projected at term end': ['Proiezione a fine contratto', 'Proyección al fin del plazo', 'Projection en fin de terme', 'Prognose zum Laufzeitende'],
    'not enough data': ['dati insufficienti', 'datos insuficientes', 'données insuffisantes', 'nicht genug Daten'],
    'Term': ['Durata', 'Plazo', 'Terme', 'Laufzeit'],
    'Measured (cumulative)': ['Misurato (cumulato)', 'Medido (acumulado)', 'Mesuré (cumulé)', 'Gemessen (kumuliert)'],
    'Projected (cumulative)': ['Proiettato (cumulato)', 'Proyectado (acumulado)', 'Projeté (cumulé)', 'Prognose (kumuliert)'],
    'Entitlement': ['Licenza', 'Licencia', 'Droit', 'Berechtigung'],
    'Projected': ['Proiettato', 'Proyectado', 'Projeté', 'Prognose'],
    'Cumulative': ['Cumulato', 'Acumulado', 'Cumulé', 'Kumuliert'],
    'Contract month': ['Mese contrattuale', 'Mes de contrato', 'Mois de contrat', 'Vertragsmonat'],
    'Period': ['Periodo', 'Período', 'Période', 'Zeitraum'],
    'Data coverage': ['Copertura dati', 'Cobertura de datos', 'Couverture des données', 'Datenabdeckung'],
    'complete': ['completa', 'completa', 'complet', 'vollständig'],
    '(so far)': ['(finora)', '(hasta ahora)', '(à ce jour)', '(bisher)'],
    'No SKUs configured': ['Nessuna SKU configurata', 'No hay SKU configuradas', 'Aucune SKU configurée', 'Keine SKUs konfiguriert'],
    'Add your purchased SKUs and quantities': ['Aggiungi le SKU acquistate e le quantità', 'Añade tus SKU y cantidades adquiridas', 'Ajoutez vos SKU et quantités achetées', 'Fügen Sie Ihre gekauften SKUs und Mengen hinzu'],
    'to see usage here.': ['per vedere qui il consumo.', 'para ver aquí el uso.', "pour voir l'utilisation ici.", 'um hier die Nutzung zu sehen.'],

    // Entitlements
    'Declare the SKUs the customer has purchased and their quantities. Annual SKUs (Customer Identity aMAU, M2M tokens) need the contract start date from the Order Form: consumption is summed from that date over the term, and projected to the end of the term. Add one row per contract term; a renewal is a new row with the new start date.': ['Dichiara le SKU acquistate dal cliente e le relative quantità. Le SKU annuali (aMAU Customer Identity, token M2M) richiedono la data di inizio contratto dall\'Order Form: il consumo è sommato da quella data sulla durata e proiettato a fine contratto. Aggiungi una riga per ogni periodo contrattuale; un rinnovo è una nuova riga con la nuova data di inizio.', 'Declara las SKU adquiridas por el cliente y sus cantidades. Las SKU anuales (aMAU de Customer Identity, tokens M2M) necesitan la fecha de inicio del contrato del Order Form: el consumo se suma desde esa fecha durante el plazo y se proyecta al final. Añade una fila por plazo contractual; una renovación es una fila nueva con la nueva fecha de inicio.', 'Déclarez les SKU achetées par le client et leurs quantités. Les SKU annuelles (aMAU Customer Identity, jetons M2M) nécessitent la date de début du contrat (Order Form) : la consommation est cumulée depuis cette date et projetée à la fin du terme. Ajoutez une ligne par terme contractuel ; un renouvellement est une nouvelle ligne avec la nouvelle date de début.', 'Erfassen Sie die vom Kunden erworbenen SKUs und Mengen. Jährliche SKUs (Customer-Identity-aMAU, M2M-Tokens) benötigen das Vertragsbeginn-Datum aus dem Order Form: Der Verbrauch wird ab diesem Datum summiert und bis zum Laufzeitende hochgerechnet. Eine Zeile pro Vertragslaufzeit; eine Verlängerung ist eine neue Zeile mit neuem Startdatum.'],
    'You need the admin_access role to change entitlements.': ['Serve il ruolo admin_access per modificare le licenze.', 'Necesitas el rol admin_access para cambiar las licencias.', 'Le rôle admin_access est requis pour modifier les droits.', 'Zum Ändern ist die Rolle admin_access erforderlich.'],
    'SKU': ['SKU', 'SKU', 'SKU', 'SKU'],
    'Quantity': ['Quantità', 'Cantidad', 'Quantité', 'Menge'],
    'Contract start': ['Inizio contratto', 'Inicio de contrato', 'Début du contrat', 'Vertragsbeginn'],
    'Months': ['Mesi', 'Meses', 'Mois', 'Monate'],
    'Label / note': ['Etichetta / nota', 'Etiqueta / nota', 'Libellé / note', 'Bezeichnung / Notiz'],
    '+ Add SKU': ['+ Aggiungi SKU', '+ Añadir SKU', '+ Ajouter une SKU', '+ SKU hinzufügen'],
    'Save entitlements': ['Salva licenze', 'Guardar licencias', 'Enregistrer les droits', 'Berechtigungen speichern'],
    'Entitlements saved': ['Licenze salvate', 'Licencias guardadas', 'Droits enregistrés', 'Berechtigungen gespeichert'],
    'Annual SKUs need a contract start date.': ['Le SKU annuali richiedono una data di inizio contratto.', 'Las SKU anuales necesitan fecha de inicio de contrato.', 'Les SKU annuelles nécessitent une date de début de contrat.', 'Jährliche SKUs benötigen ein Vertragsbeginn-Datum.'],
    'No SKUs configured yet. Click “Add SKU”.': ['Nessuna SKU configurata. Clicca “Aggiungi SKU”.', 'Aún no hay SKU. Pulsa «Añadir SKU».', 'Aucune SKU configurée. Cliquez sur « Ajouter une SKU ».', 'Noch keine SKUs. Klicken Sie auf „SKU hinzufügen“.'],
    'Manual usage': ['Uso manuale', 'Uso manual', 'Utilisation manuelle', 'Manuelle Nutzung'],
    'Some products cannot be measured from the Okta API (for example MFA enrolments, Privileged Access resource units, AI agent assignments). Enter the current value here, for example from an official usage report. The latest value is used on the SKU usage page.': ['Alcuni prodotti non sono misurabili dalle API Okta (ad esempio registrazioni MFA, resource unit di Privileged Access, assegnazioni di agenti IA). Inserisci qui il valore attuale, ad esempio da un report ufficiale. L\'ultimo valore è usato nella pagina Uso SKU.', 'Algunos productos no se pueden medir con la API de Okta (p. ej., inscripciones MFA, resource units de Privileged Access, asignaciones de agentes de IA). Introduce aquí el valor actual, por ejemplo de un informe oficial. El último valor se usa en la página de uso de SKU.', "Certains produits ne sont pas mesurables via l'API Okta (p. ex. inscriptions MFA, resource units Privileged Access, affectations d'agents IA). Saisissez ici la valeur actuelle, par exemple issue d'un rapport officiel. La dernière valeur est utilisée sur la page d'utilisation des SKU.", 'Manche Produkte lassen sich nicht über die Okta-API messen (z. B. MFA-Registrierungen, Privileged-Access-Resource-Units, KI-Agenten-Zuweisungen). Tragen Sie hier den aktuellen Wert ein, z. B. aus einem offiziellen Bericht. Der neueste Wert wird auf der SKU-Nutzungsseite verwendet.'],
    'Save value': ['Salva valore', 'Guardar valor', 'Enregistrer la valeur', 'Wert speichern'],
    'Value saved': ['Valore salvato', 'Valor guardado', 'Valeur enregistrée', 'Wert gespeichert'],
    'Date': ['Data', 'Fecha', 'Date', 'Datum'],
    'Value': ['Valore', 'Valor', 'Valeur', 'Wert'],
    'Note ': ['Nota', 'Nota', 'Note', 'Notiz'],
    'No manual values yet.': ['Nessun valore manuale.', 'Aún no hay valores manuales.', 'Aucune valeur manuelle.', 'Noch keine manuellen Werte.'],
    'Current usage': ['Uso attuale', 'Uso actual', 'Utilisation actuelle', 'Aktuelle Nutzung'],
    'Source / note (optional)': ['Fonte / nota (opzionale)', 'Fuente / nota (opcional)', 'Source / note (facultatif)', 'Quelle / Notiz (optional)'],
    'optional': ['opzionale', 'opcional', 'facultatif', 'optional'],
  };
  // Patterns for text containing numbers/names. Each: [regex, {lang: template}] ($1.. = captures)
  const P = [
    [/^(\S+) of (\S+) (\S+)$/, { it: '$1 di $2 $3', es: '$1 de $2 $3', fr: '$1 sur $2 $3', de: '$1 von $2 $3' }],
    [/^(\S+) of entitlement$/, { it: '$1 della licenza', es: '$1 de la licencia', fr: '$1 du droit', de: '$1 der Berechtigung' }],
    [/^(\S+) used$/, { it: '$1 usato', es: '$1 usado', fr: '$1 utilisé', de: '$1 verwendet' }],
    [/^as of (.+)$/, { it: 'al $1', es: 'a fecha $1', fr: 'au $1', de: 'Stand $1' }],
    [/^(\d+)\/(\d+) days$/, { it: '$1/$2 giorni', es: '$1/$2 días', fr: '$1/$2 jours', de: '$1/$2 Tage' }],
    [/^Collecting… (\d+)\/(\d+) days$/, { it: 'Raccolta… $1/$2 giorni', es: 'Recopilando… $1/$2 días', fr: 'Collecte… $1/$2 jours', de: 'Sammle… $1/$2 Tage' }],
    [/^Last collection: (\S+) · (.+)$/, { it: 'Ultima raccolta: $1 · $2', es: 'Última recopilación: $1 · $2', fr: 'Dernière collecte : $1 · $2', de: 'Letzte Sammlung: $1 · $2' }],
    [/^(\d+) catalog SKU\(s\) not configured$/, { it: '$1 SKU del catalogo non configurate', es: '$1 SKU del catálogo sin configurar', fr: '$1 SKU du catalogue non configurées', de: '$1 Katalog-SKUs nicht konfiguriert' }],
    [/^Showing cached data \((\d+) minutes old\)(.*)$/, { it: 'Dati in cache ($1 minuti fa)$2', es: 'Mostrando datos en caché (hace $1 minutos)$2', fr: 'Données en cache (il y a $1 minutes)$2', de: 'Zwischengespeicherte Daten (vor $1 Minuten)$2' }],
    [/^Row (\d+): annual SKUs need a contract start date$/, { it: 'Riga $1: le SKU annuali richiedono la data di inizio contratto', es: 'Fila $1: las SKU anuales necesitan fecha de inicio', fr: 'Ligne $1 : les SKU annuelles nécessitent une date de début', de: 'Zeile $1: Jährliche SKUs benötigen ein Startdatum' }],
  ];

  const supported = Object.keys(LANGS);
  let lang = 'en';
  const qp = new URLSearchParams(location.search).get('lang');
  try { if (qp && supported.includes(qp)) localStorage.setItem(KEY, qp); lang = localStorage.getItem(KEY) || ''; } catch (e) { lang = qp || ''; }
  if (!supported.includes(lang)) { const n = (navigator.language || 'en').slice(0, 2).toLowerCase(); lang = supported.includes(n) ? n : 'en'; }
  const idx = { it: 0, es: 1, fr: 2, de: 3 };

  const norm = s => s.replace(/\s+/g, ' ').trim();
  function tr(text) {
    if (lang === 'en') return text;
    const m = /^(\s*)([\s\S]*?)(\s*)$/.exec(text);
    const core = norm(m[2]);
    if (!core) return text;
    let out = null;
    const e = D[core] || D[core + ' '];
    if (e && e[idx[lang]]) out = e[idx[lang]];
    else for (const [re, t] of P) { const r = re.exec(core); if (r) { out = t[lang].replace(/\$(\d)/g, (_, i) => r[i]); break; } }
    return out === null ? text : m[1] + out + m[3];
  }

  const ATTRS = ['placeholder', 'title', 'aria-label'];
  const recs = new WeakMap(); // node -> {orig, shown}
  const attrRecs = new WeakMap(); // el -> {attr: {orig, shown}}
  function doText(node) {
    const p = node.parentNode;
    if (p && /^(SCRIPT|STYLE|TEXTAREA|CODE)$/.test(p.nodeName)) return;
    if (p && p.closest && p.closest('[data-no-i18n]')) return;
    let r = recs.get(node);
    const orig = r && node.nodeValue === r.shown ? r.orig : node.nodeValue;
    const shown = tr(orig);
    if (shown !== node.nodeValue) node.nodeValue = shown;
    recs.set(node, { orig, shown });
  }
  function doAttrs(el) {
    let rec = attrRecs.get(el); if (!rec) { rec = {}; attrRecs.set(el, rec); }
    for (const a of ATTRS) {
      if (!el.hasAttribute(a)) continue;
      const cur = el.getAttribute(a), r = rec[a];
      const orig = r && cur === r.shown ? r.orig : cur;
      const shown = tr(orig);
      if (shown !== cur) el.setAttribute(a, shown);
      rec[a] = { orig, shown };
    }
  }
  function walk(root) {
    if (!root) return;
    if (root.nodeType === 3) { doText(root); return; }
    if (root.nodeType !== 1 && root.nodeType !== 9) return;
    if (root.nodeType === 1) doAttrs(root);
    const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT);
    let n; while ((n = w.nextNode())) { n.nodeType === 3 ? doText(n) : doAttrs(n); }
  }
  let busy = false;
  const mo = new MutationObserver(muts => {
    if (busy) return; busy = true;
    try {
      for (const m of muts) {
        if (m.type === 'characterData') doText(m.target);
        else if (m.type === 'attributes') doAttrs(m.target);
        else m.addedNodes.forEach(walk);
      }
    } finally { busy = false; }
  });
  function start() {
    document.documentElement.lang = lang;
    walk(document.body);
    mo.observe(document.body, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ATTRS });
  }
  // Localized renderings of server alerts, keyed by alert code (params come from the API).
  const AL = {
    APP_LIMIT_EXCEEDED: { it: 'Alcuni utenti hanno più di {limit} applicazioni assegnate.', es: 'Algunos usuarios tienen más de {limit} aplicaciones asignadas.', fr: 'Certains utilisateurs ont plus de {limit} applications attribuées.', de: 'Einige Benutzer haben mehr als {limit} zugewiesene Anwendungen.' },
    FLOW_LIMIT_EXCEEDED: { it: '{flows} workflow attivi superano il limite di {limit}.', es: '{flows} flujos activos superan el límite de {limit}.', fr: '{flows} workflows actifs dépassent la limite de {limit}.', de: '{flows} aktive Workflows überschreiten das Limit von {limit}.' },
    MUST_MATCH: { it: 'La quantità deve coincidere con quella di {other}.', es: 'La cantidad debe coincidir con la de {other}.', fr: 'La quantité doit correspondre à celle de {other}.', de: 'Die Menge muss der von {other} entsprechen.' },
    APP_COUNT_EXCEEDED: { it: '{apps} applicazioni in uso superano il limite di {limit}.', es: '{apps} aplicaciones en uso superan el límite de {limit}.', fr: '{apps} applications utilisées dépassent la limite de {limit}.', de: '{apps} genutzte Anwendungen überschreiten das Limit von {limit}.' },
    CAPPED_BY: { it: 'La quantità non può superare quella di {other}.', es: 'La cantidad no puede superar la de {other}.', fr: 'La quantité ne peut pas dépasser celle de {other}.', de: 'Die Menge darf die von {other} nicht überschreiten.' },
    TERM_NOT_STARTED: { it: 'Il periodo contrattuale inizia il {termStart}. Prima di tale data non viene conteggiato alcun dato.', es: 'El período del contrato comienza el {termStart}. No se cuentan datos antes de esa fecha.', fr: 'La période contractuelle commence le {termStart}. Aucune donnée n’est comptée avant cette date.', de: 'Die Vertragslaufzeit beginnt am {termStart}. Davor werden keine Daten gezählt.' },
    NO_DATA: { it: 'Per questo periodo contrattuale non sono ancora stati raccolti dati. Avvia una raccolta o attendi lo scheduler.', es: 'Aún no se han recopilado datos para este período del contrato. Ejecute una recopilación o espere al programador.', fr: 'Aucune donnée n’a encore été collectée pour cette période contractuelle. Lancez une collecte ou attendez le planificateur.', de: 'Für diese Vertragslaufzeit wurden noch keine Daten erfasst. Starten Sie eine Erfassung oder warten Sie auf den Scheduler.' },
    PARTIAL_DATA: { it: 'Dati parziali: {parts}. Il valore {unit} consumato finora è un limite inferiore e NON è adatto a una misura precisa. I System Log di Okta sono conservati solo 90 giorni, quindi i mesi precedenti non sono recuperabili; usa i report di utilizzo ufficiali di Okta per il valore esatto.', es: 'Datos parciales: {parts}. El consumo de {unit} hasta ahora es un límite inferior y NO es adecuado como medición precisa. Los System Logs de Okta solo se conservan 90 días, por lo que los meses anteriores no se pueden recuperar; use los informes de uso oficiales de Okta para la cifra exacta.', fr: 'Données partielles : {parts}. La consommation de {unit} à ce jour est une borne inférieure et ne convient PAS à une mesure précise. Les System Logs Okta ne sont conservés que 90 jours ; les mois antérieurs sont irrécupérables. Utilisez les rapports d’utilisation officiels d’Okta pour le chiffre exact.', de: 'Teildaten: {parts}. Der bisherige Verbrauch ({unit}) ist eine Untergrenze und NICHT als genaue Messung geeignet. Okta System Logs werden nur 90 Tage aufbewahrt, frühere Monate sind nicht wiederherstellbar; nutzen Sie die offiziellen Okta-Nutzungsberichte für den genauen Wert.' },
    PARTIAL_LATE: { it: 'la raccolta inizia il {firstCollected}, {lateGap} giorno/i dopo l’inizio del periodo ({termStart})', es: 'la recopilación comienza el {firstCollected}, {lateGap} día(s) después del inicio del período ({termStart})', fr: 'la collecte commence le {firstCollected}, {lateGap} jour(s) après le début de la période ({termStart})', de: 'die Erfassung beginnt am {firstCollected}, {lateGap} Tag(e) nach Laufzeitbeginn ({termStart})' },
    PARTIAL_MISSING: { it: '{missingDays} giorno/i trascorsi senza dati raccolti', es: '{missingDays} día(s) transcurridos sin datos recopilados', fr: '{missingDays} jour(s) écoulés sans données collectées', de: '{missingDays} vergangene Tag(e) ohne erfasste Daten' },
    PROJECTION: { it: 'La proiezione assume la media di {basis} per i mesi rimanenti{missing}.', es: 'La proyección asume el promedio de {basis} para los meses restantes{missing}.', fr: 'La projection suppose la moyenne de {basis} pour les mois restants{missing}.', de: 'Die Prognose nimmt den Durchschnitt von {basis} für die verbleibenden Monate an{missing}.' },
    PROJ_CLOSED: { it: '{n} mese/i contrattuale/i completo/i', es: '{n} mes(es) completo(s) del contrato', fr: '{n} mois contractuel(s) complet(s)', de: '{n} vollständige(n) Vertragsmonat(e)' },
    PROJ_PRORATED: { it: 'mese corrente finora (in proporzione)', es: 'el mes actual hasta ahora (prorrateado)', fr: 'le mois en cours à ce jour (au prorata)', de: 'den bisherigen laufenden Monat (anteilig)' },
    PROJ_MISSING: { it: ' e per i mesi trascorsi senza dati (perciò la linea proiettata parte sopra quella misurata)', es: ' y para los meses transcurridos sin datos (por eso la línea proyectada empieza por encima de la medida)', fr: ' et pour les mois écoulés sans données (la ligne projetée démarre donc au-dessus de la mesurée)', de: ' und für vergangene Monate ohne Daten (daher beginnt die Prognoselinie über der gemessenen)' },
    LOW_CONFIDENCE: { it: 'Proiezione a bassa affidabilità: non è ancora disponibile alcun mese contrattuale completo.', es: 'Proyección de baja confianza: aún no hay ningún mes completo del contrato.', fr: 'Projection peu fiable : aucun mois contractuel complet n’est encore disponible.', de: 'Prognose mit geringer Verlässlichkeit: noch kein vollständiger Vertragsmonat verfügbar.' },
    OVER_ENTITLEMENT: { it: 'Il consumo di {consumed} {unit} supera la licenza di {quantity}.', es: 'El consumo de {consumed} {unit} supera el derecho contratado de {quantity}.', fr: 'La consommation de {consumed} {unit} dépasse le droit de {quantity}.', de: 'Der Verbrauch von {consumed} {unit} überschreitet die Berechtigung von {quantity}.' },
    PROJECTED_OVER: { it: 'Il consumo previsto a fine periodo ({projectedEnd} {unit}) supera la licenza di {quantity}{cross}.', es: 'El consumo proyectado al final del período ({projectedEnd} {unit}) supera el derecho de {quantity}{cross}.', fr: 'La consommation projetée en fin de période ({projectedEnd} {unit}) dépasse le droit de {quantity}{cross}.', de: 'Der prognostizierte Verbrauch am Laufzeitende ({projectedEnd} {unit}) überschreitet die Berechtigung von {quantity}{cross}.' },
    CROSS: { it: '; superamento previsto nel mese contrattuale {m}', es: '; se prevé superarlo en el mes {m} del contrato', fr: ' ; dépassement attendu au mois contractuel {m}', de: '; Überschreitung im Vertragsmonat {m} erwartet' },
  };
  function alertText(a) {
    if (lang === 'en' || !a || !AL[a.code]) return a ? a.message : '';
    const p = a.params || {};
    const L = n => Number(n).toLocaleString(LOCALES[lang]);
    const fill = (tpl, v) => tpl.replace(/\{(\w+)\}/g, (_, k) => (v[k] !== undefined && v[k] !== null ? v[k] : ''));
    const g = k => AL[k][lang];
    switch (a.code) {
      case 'PARTIAL_DATA': {
        const parts = [];
        if (p.firstCollected) parts.push(fill(g('PARTIAL_LATE'), p));
        if (p.missingDays > 0) parts.push(fill(g('PARTIAL_MISSING'), p));
        return fill(g('PARTIAL_DATA'), { parts: parts.join('; '), unit: p.unit });
      }
      case 'PROJECTION':
        return fill(g('PROJECTION'), { basis: p.closedMonths > 0 ? fill(g('PROJ_CLOSED'), { n: p.closedMonths }) : g('PROJ_PRORATED'), missing: p.hasMissing ? g('PROJ_MISSING') : '' });
      case 'OVER_ENTITLEMENT':
        return fill(g('OVER_ENTITLEMENT'), { consumed: L(p.consumed), quantity: L(p.quantity), unit: p.unit });
      case 'PROJECTED_OVER':
        return fill(g('PROJECTED_OVER'), { projectedEnd: L(p.projectedEnd), quantity: L(p.quantity), unit: p.unit, cross: p.crossMonth ? fill(g('CROSS'), { m: p.crossMonth }) : '' });
      default: return fill(g(a.code), p);
    }
  }
  window.I18n = {
    alert: alertText,
    langs: LANGS,
    lang: () => lang,
    locale: () => LOCALES[lang],
    t: (s, vars) => { let o = tr(s); if (vars) o = o.replace(/\{(\w+)\}/g, (_, k) => vars[k] ?? ''); return o; },
    set(l) {
      if (!supported.includes(l)) return;
      lang = l; try { localStorage.setItem(KEY, l); } catch (e) { /* ignore */ }
      document.documentElement.lang = l; busy = true; walk(document.body); busy = false;
      window.dispatchEvent(new Event('langchange'));
    },
  };
  if (document.body) start(); else document.addEventListener('DOMContentLoaded', start);
})();

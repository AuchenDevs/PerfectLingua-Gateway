package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

const (
	langCookie        = "gw_lang"
	langCookieMaxAge  = 31536000
	tecnoCampusDomain = "tecnocampus.cat"
)

type i18nText struct {
	CA string
	ES string
}

// i18nDict maps the English source text to Catalan and Spanish.
var i18nDict = map[string]i18nText{
	// Login / onboarding / shell
	"PerfectLingua — Sign in":      {"PerfectLingua — Inicia sessió", "PerfectLingua — Iniciar sesión"},
	"Private proofreading gateway": {"Passarel·la privada de correcció", "Pasarela privada de corrección"},
	"Sign in":                      {"Inicia sessió", "Iniciar sesión"},
	"or":                           {"o", "o"},
	"Continue with Google":         {"Continua amb Google", "Continuar con Google"},
	"Gateway":                      {"Passarel·la", "Pasarela"},
	"Editor":                       {"Editor", "Editor"},
	"Dashboard":                    {"Tauler", "Panel"},
	"Debug":                        {"Depuració", "Depuración"},
	"Main navigation":              {"Navegació principal", "Navegación principal"},
	"Privacy":                      {"Privadesa", "Privacidad"},
	"Privacy policy":               {"Política de privadesa", "Política de privacidad"},
	"Language":                     {"Idioma", "Idioma"},
	"Sign out":                     {"Tanca la sessió", "Cerrar sesión"},
	"Shown once":                   {"Mostrat una sola vegada", "Mostrado una sola vez"},
	"Copy password":                {"Copia la contrasenya", "Copiar contraseña"},
	"Copy URL":                     {"Copia l'URL", "Copiar URL"},
	"Copy it now; it cannot be recovered later.": {"Copia-ho ara; no es pot recuperar després.", "Cópialo ahora; no se puede recuperar después."},
	"New password for":                           {"Contrasenya nova per a", "Contraseña nueva para"},
	"Finish Google sign-up":                      {"Acaba el registre amb Google", "Finaliza el registro con Google"},
	"Set a password to finish creating your account. Minimum 8 characters.": {"Estableix una contrasenya per acabar de crear el compte. Mínim 8 caràcters.", "Establece una contraseña para terminar de crear la cuenta. Mínimo 8 caracteres."},
	"Set password — PerfectLingua":                                          {"Estableix la contrasenya — PerfectLingua", "Establecer la contraseña — PerfectLingua"},
	"Set password":                                                          {"Estableix la contrasenya", "Establecer contraseña"},
	"Password":                                                              {"Contrasenya", "Contraseña"},
	"Username":                                                              {"Nom d'usuari", "Nombre de usuario"},
	"Show":                                                                  {"Mostra", "Mostrar"},
	"Show password":                                                         {"Mostra la contrasenya", "Mostrar contraseña"},
	"Hide password":                                                         {"Amaga la contrasenya", "Ocultar contraseña"},
	"Confirm password":                                                      {"Confirma la contrasenya", "Confirmar contraseña"},
	"Repeat new password":                                                   {"Repeteix la contrasenya nova", "Repite la contraseña nueva"},
	"Leave blank to keep":                                                   {"Deixa-ho en blanc per mantenir-la", "Déjalo en blanco para mantenerla"},
	"New password":                                                          {"Contrasenya nova", "Contraseña nueva"},
	"Current password":                                                      {"Contrasenya actual", "Contraseña actual"},
	"Confirm new password":                                                  {"Confirma la contrasenya nova", "Confirmar contraseña nueva"},
	"Change password":                                                       {"Canvia la contrasenya", "Cambiar contraseña"},
	"Updates your password and signs out your other sessions. Minimum 8 characters.": {"Actualitza la contrasenya i tanca les altres sessions. Mínim 8 caràcters.", "Actualiza tu contraseña y cierra tus otras sesiones. Mínimo 8 caracteres."},
	"Danger zone — PerfectLingua": {"Zona de perill — PerfectLingua", "Zona de peligro — PerfectLingua"},
	"Danger zone":                 {"Zona de perill", "Zona de peligro"},

	// Dashboard
	"Dashboard — PerfectLingua": {"Tauler — PerfectLingua", "Panel — PerfectLingua"},
	"New extension URL":         {"URL nova de l'extensió", "Nueva URL de la extensión"},
	"This URL is a bearer credential. Keep it out of screenshots, chat and logs.": {"Aquesta URL és una credencial d'accés. No la posis en captures, xats ni registres.", "Esta URL es una credencial de acceso. No la pongas en capturas, chats ni registros."},
	"Your device tokens": {"Els testimonis dels teus dispositius", "Tus tokens de dispositivo"},
	"Tokens are private to your account. One URL per browser or device; revoking takes effect immediately.": {"Els testimonis són privats del teu compte. Una URL per navegador o dispositiu; revocar-los té efecte immediat.", "Los tokens son privados de tu cuenta. Una URL por navegador o dispositivo; revocarlos tiene efecto inmediato."},
	"Expiry (days)": {"Caducitat (dies)", "Caducidad (días)"},
	"Create token":  {"Crea un testimoni", "Crear token"},
	"Label":         {"Etiqueta", "Etiqueta"},
	"Status":        {"Estat", "Estado"},
	"Created":       {"Creat", "Creado"},
	"Expires":       {"Caduca", "Caduca"},
	"Last used":     {"Últim ús", "Último uso"},
	"Actions":       {"Accions", "Acciones"},
	"Revoke":        {"Revoca", "Revocar"},
	"Replace":       {"Substitueix", "Reemplazar"},
	"Revoke this token? This takes effect immediately.": {"Vols revocar aquest testimoni? Té efecte immediat.", "¿Revocar este token? Tiene efecto inmediato."},
	"Replacement expiry days":                           {"Dies de caducitat del substitut", "Días de caducidad del reemplazo"},
	"No device tokens yet. Create one above.":           {"Encara no hi ha testimonis de dispositiu. Crea'n un a dalt.", "Todavía no hay tokens de dispositivo. Crea uno arriba."},
	"Extension setup":                                   {"Configuració de l'extensió", "Configuración de la extensión"},
	"Use the official LanguageTool extension unchanged and point its custom server URL at one of your device tokens.": {"Fes servir l'extensió oficial de LanguageTool sense canvis i apunta la seva URL de servidor personalitzada a un dels teus testimonis.", "Usa la extensión oficial de LanguageTool sin cambios y apunta su URL de servidor personalizada a uno de tus tokens."},
	"Open LanguageTool extension settings → Advanced / Custom server.":                                                {"Obre la configuració de l'extensió de LanguageTool → Avançat / Servidor personalitzat.", "Abre la configuración de la extensión de LanguageTool → Avanzado / Servidor personalizado."},
	"Paste the full URL ending in":                                                                    {"Enganxa l'URL completa acabada en", "Pega la URL completa terminada en"},
	"and allow remote checks if prompted.":                                                            {"i permet les comprovacions remotes si et demana.", "y permite las comprobaciones remotas si lo solicita."},
	"Add English (Australian) and Catalan (ca-ES) variants where available.":                          {"Afegeix les variants d'anglès (australià) i català (ca-ES) on estiguin disponibles.", "Añade las variantes de inglés (australiano) y catalán (ca-ES) donde estén disponibles."},
	"Use a separate token for each browser or device; replace or revoke lost tokens above.":           {"Fes servir un testimoni diferent per a cada navegador o dispositiu; substitueix o revoca els perduts a dalt.", "Usa un token distinto para cada navegador o dispositivo; reemplaza o revoca los perdidos arriba."},
	"The extension URL is a secret. Anyone with it can use the token until it expires or is revoked.": {"L'URL de l'extensió és un secret. Qui la tingui pot usar el testimoni fins que caduqui o es revoqui.", "La URL de la extensión es un secreto. Cualquiera que la tenga puede usar el token hasta que caduque o se revoque."},
	"Your stats":                {"Les teves estadístiques", "Tus estadísticas"},
	"All time · 30-day chart":   {"Tot el temps · gràfic de 30 dies", "Todo el tiempo · gráfico de 30 días"},
	"Total words":               {"Paraules totals", "Palabras totales"},
	"Total mistakes":            {"Errors totals", "Errores totales"},
	"Checks":                    {"Comprovacions", "Comprobaciones"},
	"Mistakes caught":           {"Errors detectats", "Errores detectados"},
	"Checks run":                {"Comprovacions fetes", "Comprobaciones realizadas"},
	"Words checked per day":     {"Paraules comprovades per dia", "Palabras comprobadas por día"},
	"Mistakes found per day":    {"Errors trobats per dia", "Errores encontrados por día"},
	"Mistakes found":            {"Errors trobats", "Errores encontrados"},
	"Words checked":             {"Paraules comprovades", "Palabras comprobadas"},
	"Activity summary":          {"Resum d'activitat", "Resumen de actividad"},
	"Daily activity":            {"Activitat diària", "Actividad diaria"},
	"Most common mistakes":      {"Errors més freqüents", "Errores más frecuentes"},
	"No mistakes recorded yet.": {"Encara no s'han registrat errors.", "Todavía no se han registrado errores."},
	"Detailed stats are off. Only total words, checks and errors are stored.": {"Les estadístiques detallades estan desactivades. Només es desen el total de paraules, comprovacions i errors.", "Las estadísticas detalladas están desactivadas. Solo se guardan el total de palabras, comprobaciones y errores."},
	"No activity yet. Stats appear after you check some text.":                {"Encara no hi ha activitat. Les estadístiques apareixen després de comprovar text.", "Todavía no hay actividad. Las estadísticas aparecen después de comprobar texto."},
	"No checks recorded yet. Stats appear after you check text.":              {"Encara no hi ha comprovacions. Les estadístiques apareixen després de comprovar text.", "Todavía no hay comprobaciones. Las estadísticas aparecen después de comprobar texto."},
	"Daily words and mistakes chart":                                          {"Gràfic diari de paraules i errors", "Gráfico diario de palabras y errores"},
	"Desktop Chrome":                                                          {"Chrome d'escriptori", "Chrome de escritorio"},

	// Debug playground
	"Debug — PerfectLingua":         {"Depuració — PerfectLingua", "Depuración — PerfectLingua"},
	"Debug · Validation playground": {"Depuració · Zona de proves de validació", "Depuración · Zona de pruebas de validación"},
	"Text is sent to the local engine for this request and is not stored. Checks add aggregate counts to your stats.": {"El text s'envia al motor local per a aquesta sol·licitud i no es desa. Les comprovacions afegeixen comptadors agregats a les estadístiques.", "El texto se envía al motor local para esta solicitud y no se guarda. Las comprobaciones añaden contadores agregados a tus estadísticas."},
	"Spanish":                      {"Castellà", "Español"},
	"Catalan":                      {"Català", "Catalán"},
	"English (AU)":                 {"Anglès (AU)", "Inglés (AU)"},
	"Auto-detect":                  {"Detecta automàticament", "Detectar automáticamente"},
	"es-ES — Spanish":              {"es-ES — Castellà", "es-ES — Español"},
	"ca-ES — Catalan":              {"ca-ES — Català", "ca-ES — Catalán"},
	"en-AU — English (Australian)": {"en-AU — Anglès (australià)", "en-AU — Inglés (australiano)"},
	"Text to check":                {"Text a comprovar", "Texto a comprobar"},
	"Auto-check polling · Ctrl/⌘ + Enter for immediate check": {"Comprovació automàtica periòdica · Ctrl/⌘ + Enter per comprovar ara", "Comprobación automática periódica · Ctrl/⌘ + Enter para comprobar ahora"},
	"Debug polling": {"Sondeig de depuració", "Sondeo de depuración"},
	"Automatic checks for this debug playground run on this interval.": {"Les comprovacions automàtiques d'aquesta zona de proves s'executen amb aquest interval.", "Las comprobaciones automáticas de esta zona de pruebas se ejecutan con este intervalo."},
	"Admin:":                                    {"Administrador:", "Administrador:"},
	"disables polling;":                         {"desactiva el sondeig;", "desactiva el sondeo;"},
	"means literal 0 ms delay.":                 {"vol dir un retard literal de 0 ms.", "significa un retardo literal de 0 ms."},
	"Minimum 200 ms.":                           {"Mínim 200 ms.", "Mínimo 200 ms."},
	"Polling interval (ms)":                     {"Interval de sondeig (ms)", "Intervalo de sondeo (ms)"},
	"Sample sentences":                          {"Frases d'exemple", "Frases de ejemplo"},
	"Type or paste text, or load a sample…":     {"Escriu o enganxa text, o carrega un exemple…", "Escribe o pega texto, o carga un ejemplo…"},
	"Suggestions:":                              {"Suggeriments:", "Sugerencias:"},
	"No matches — no issues found.":             {"Sense coincidències — no s'ha trobat cap problema.", "Sin coincidencias — no se ha encontrado ningún problema."},
	"(no message)":                              {"(sense missatge)", "(sin mensaje)"},
	"Request failed: network or gateway error.": {"La sol·licitud ha fallat: error de xarxa o de la passarel·la.", "La solicitud ha fallado: error de red o de la pasarela."},
	"Request failed:":                           {"La sol·licitud ha fallat:", "La solicitud ha fallado:"},
	"Are you sure?":                             {"N'estàs segur?", "¿Estás seguro?"},
	"Saved:":                                    {"Desat:", "Guardado:"},
	"Current:":                                  {"Actual:", "Actual:"},
	"disabled":                                  {"desactivat", "desactivado"},

	// Editor
	"Editor — PerfectLingua":       {"Editor — PerfectLingua", "Editor — PerfectLingua"},
	"0 words":                      {"0 paraules", "0 palabras"},
	"0 characters":                 {"0 caràcters", "0 caracteres"},
	"Preview":                      {"Previsualització", "Vista previa"},
	"grammar":                      {"gramàtica", "gramática"},
	"Issues":                       {"Problemes", "Problemas"},
	"Text editor":                  {"Editor de text", "Editor de texto"},
	"Markdown formatting":          {"Formatació Markdown", "Formato Markdown"},
	"Bold (Ctrl+B)":                {"Negreta (Ctrl+B)", "Negrita (Ctrl+B)"},
	"Italic (Ctrl+I)":              {"Cursiva (Ctrl+I)", "Cursiva (Ctrl+I)"},
	"Strikethrough (Ctrl+Shift+X)": {"Ratllat (Ctrl+Shift+X)", "Tachado (Ctrl+Shift+X)"},
	"Inline code (Ctrl+E)":         {"Codi en línia (Ctrl+E)", "Código en línea (Ctrl+E)"},
	"Link (Ctrl+L)":                {"Enllaç (Ctrl+L)", "Enlace (Ctrl+L)"},
	"Heading":                      {"Títol", "Título"},
	"Bulleted list":                {"Llista amb pics", "Lista con viñetas"},
	"Numbered list":                {"Llista numerada", "Lista numerada"},
	"Write or paste text. Markdown preview and checks update automatically…": {"Escriu o enganxa text. La previsualització Markdown i les comprovacions s'actualitzen automàticament…", "Escribe o pega texto. La vista previa Markdown y las comprobaciones se actualizan automáticamente…"},
	"Resize editor and preview": {"Redimensiona l'editor i la previsualització", "Redimensiona el editor y la vista previa"},
	"Suggestion":                {"Suggeriment", "Sugerencia"},
	"Close":                     {"Tanca", "Cerrar"},
	"No suggestions.":           {"Cap suggeriment.", "Sin sugerencias."},
	"Nothing to preview.":       {"Res a previsualitzar.", "Nada que previsualizar."},
	"Ctrl+D duplicate · Ctrl+Shift+K delete · Alt+↑/↓ move": {"Ctrl+D duplica · Ctrl+Shift+K esborra · Alt+↑/↓ mou", "Ctrl+D duplica · Ctrl+Shift+K borra · Alt+↑/↓ mueve"},
	"Detected:": {"Detectat:", "Detectado:"},
	"Welcome, %s. As a TecnoCampus student you have free access to PerfectLingua.": {"Benvolgut/da, %s: et donem la benvinguda a PerfectLingua. Com a estudiant de TecnoCampus tens accés gratuït.", "Bienvenido/a, %s. Como estudiante de TecnoCampus tienes acceso gratuito a PerfectLingua."},
	"Completing Google sign-in…":       {"Completant l'inici de sessió amb Google…", "Completando el inicio de sesión con Google…"},
	"Return to sign in":                {"Torna a l'inici de sessió", "Volver al inicio de sesión"},
	"Copied":                           {"Copiat", "Copiado"},
	"Also revoke all my device tokens": {"Revoca també tots els testimonis dels meus dispositius", "Revocar también todos mis tokens de dispositivo"},
	"Google sign-in":                   {"Inici de sessió amb Google", "Inicio de sesión con Google"},
	"Signed in with":                   {"Sessió iniciada amb", "Sesión iniciada con"},
	"Unlink Google":                    {"Desenllaça Google", "Desvincular Google"},
	"Unlink":                           {"Desenllaça", "Desvincular"},
	"This is the Google account used to register this account; it cannot be unlinked.":     {"Aquest és el compte de Google amb què es va registrar el compte; no es pot desenllaçar.", "Esta es la cuenta de Google usada para registrar la cuenta; no se puede desvincular."},
	"Password confirmed. Choose the Google account to link in the next few minutes.":       {"Contrasenya confirmada. Tria el compte de Google per enllaçar en els pròxims minuts.", "Contraseña confirmada. Elige la cuenta de Google para vincular en los próximos minutos."},
	"Link a Google account to sign in without your password. Confirm your password first.": {"Enllaça un compte de Google per iniciar sessió sense contrasenya. Confirma primer la contrasenya.", "Vincula una cuenta de Google para iniciar sesión sin contraseña. Confirma primero la contraseña."},
	"Promote": {"Fes administrador", "Hacer administrador"},
	"Demote":  {"Treu administrador", "Quitar administrador"},
	"Detailed stats disabled. Only total words, checks and errors remain.": {"Estadístiques detallades desactivades. Només queden els totals de paraules, comprovacions i errors.", "Estadísticas detalladas desactivadas. Solo quedan los totales de palabras, comprobaciones y errores."},
	"Words":                             {"Paraules", "Palabras"},
	"Mistakes":                          {"Errors", "Errores"},
	"Extension server URL":              {"URL del servidor de l'extensió", "URL del servidor de la extensión"},
	"username":                          {"nom d'usuari", "nombre de usuario"},
	"No detailed mistake data yet.":     {"Encara no hi ha dades detallades d'errors.", "Todavía no hay datos detallados de errores."},
	"No mistakes found in this period.": {"No s'han trobat errors en aquest període.", "No se han encontrado errores en este periodo."},
	"All time · last 30 days":           {"Tot el temps · últims 30 dies", "Todo el tiempo · últimos 30 días"},
	"word":                              {"paraula", "palabra"},
	"words":                             {"paraules", "palabras"},
	"mistakes":                          {"errors", "errores"},
	"character":                         {"caràcter", "carácter"},
	"characters":                        {"caràcters", "caracteres"},
	"Never":                             {"Mai", "Nunca"},
	"match":                             {"coincidència", "coincidencia"},
	"matches":                           {"coincidències", "coincidencias"},
	"language":                          {"idioma", "idioma"},
	"spelling":                          {"ortografia", "ortografía"},
	"style":                             {"estil", "estilo"},
	"punctuation":                       {"puntuació", "puntuación"},
	"words and mistakes":                {"paraules i errors", "palabras y errores"},

	// Admin
	"Admin — PerfectLingua": {"Administració — PerfectLingua", "Administración — PerfectLingua"},
	"Admin":                 {"Administració", "Administración"},
	"Copy this password now. It is not stored and cannot be shown again.":                       {"Copia aquesta contrasenya ara. No es desa i no es tornarà a mostrar.", "Copia esta contraseña ahora. No se guarda y no se volverá a mostrar."},
	"Share it only with the account owner. The old password and other sessions no longer work.": {"Comparteix-la només amb el propietari del compte. La contrasenya antiga i les altres sessions ja no funcionen.", "Compártela solo con el propietario de la cuenta. La contraseña antigua y las demás sesiones ya no funcionan."},
	"All-user stats": {"Estadístiques de tots els usuaris", "Estadísticas de todos los usuarios"},
	"Only the administrator can manage accounts. New users cannot manage other accounts.": {"Només l'administrador pot gestionar comptes. Els usuaris nous no poden gestionar altres comptes.", "Solo el administrador puede gestionar cuentas. Los usuarios nuevos no pueden gestionar otras cuentas."},
	"Add user":                    {"Afegeix usuari", "Añadir usuario"},
	"User":                        {"Usuari", "Usuario"},
	"Email / provider":            {"Correu / proveïdor", "Correo / proveedor"},
	"Role":                        {"Rol", "Rol"},
	"Last login":                  {"Últim inici de sessió", "Último inicio de sesión"},
	"Last access":                 {"Últim accés", "Último acceso"},
	"Last token use":              {"Últim ús del testimoni", "Último uso del token"},
	"Tokens":                      {"Testimonis", "Tokens"},
	"you":                         {"tu", "tú"},
	"Local":                       {"Local", "Local"},
	"Edit":                        {"Edita", "Editar"},
	"Confirm":                     {"Confirma", "Confirmar"},
	"Save":                        {"Desa", "Guardar"},
	"Generate password":           {"Genera una contrasenya", "Generar contraseña"},
	"Delete":                      {"Elimina", "Eliminar"},
	"Own password in Danger zone": {"Contrasenya pròpia a la zona de perill", "Contraseña propia en la zona de peligro"},
	"All tokens":                  {"Tots els testimonis", "Todos los tokens"},
	"Read-only view of every device token and its owner.": {"Vista de només lectura de cada testimoni de dispositiu i del seu propietari.", "Vista de solo lectura de cada token de dispositivo y su propietario."},
	"Owner":              {"Propietari", "Propietario"},
	"No tokens yet.":     {"Encara no hi ha testimonis.", "Todavía no hay tokens."},
	"Generated password": {"Contrasenya generada", "Contraseña generada"},
	"Statistics privacy": {"Privadesa de les estadístiques", "Privacidad de las estadísticas"},
	"Detailed stats store which rule IDs caught mistakes, per day. Basic mode keeps only total words, total errors, checks and daily word/error totals.": {"Les estadístiques detallades desen quines regles van detectar errors, per dia. El mode bàsic només guarda el total de paraules, errors, comprovacions i els totals diaris de paraules i errors.", "Las estadísticas detalladas guardan qué reglas detectaron errores, por día. El modo básico solo guarda el total de palabras, errores, comprobaciones y los totales diarios de palabras y errores."},
	"Store detailed statistics (mistake rule breakdown)": {"Desa estadístiques detallades (desglossament d'errors per regla)", "Guardar estadísticas detalladas (desglose de errores por regla)"},
	"Save stats setting": {"Desa la configuració d'estadístiques", "Guardar configuración de estadísticas"},
	"Turning detailed stats off deletes stored mistake rule breakdowns. Total words and total errors remain.": {"Desactivar les estadístiques detallades esborra els desglossaments d'errors desats. El total de paraules i el total d'errors es mantenen.", "Desactivar las estadísticas detalladas borra los desgloses de errores guardados. El total de palabras y el total de errores se mantienen."},
	"Users": {"Usuaris", "Usuarios"},

	// Auth, validation and common flash messages
	"Invalid login request.":                                    {"Sol·licitud d'inici de sessió no vàlida.", "Solicitud de inicio de sesión no válida."},
	"Login form expired. Please try again.":                     {"El formulari d'inici de sessió ha caducat. Torna-ho a provar.", "El formulario de inicio de sesión ha caducado. Inténtalo de nuevo."},
	"Invalid username or password.":                             {"Nom d'usuari o contrasenya incorrectes.", "Nombre de usuario o contraseña incorrectos."},
	"Too many login attempts. Try again later.":                 {"Massa intents d'inici de sessió. Torna-ho a provar més tard.", "Demasiados intentos de inicio de sesión. Inténtalo más tarde."},
	"Too many sign-in attempts. Try again later.":               {"Massa intents d'inici de sessió. Torna-ho a provar més tard.", "Demasiados intentos de inicio de sesión. Inténtalo más tarde."},
	"Google sign-in was cancelled.":                             {"S'ha cancel·lat l'inici de sessió amb Google.", "Se ha cancelado el inicio de sesión con Google."},
	"Google sign-in failed. Please try again.":                  {"Ha fallat l'inici de sessió amb Google. Torna-ho a provar.", "Ha fallado el inicio de sesión con Google. Inténtalo de nuevo."},
	"Google sign-in expired. Please try again.":                 {"L'inici de sessió amb Google ha caducat. Torna-ho a provar.", "El inicio de sesión con Google ha caducado. Inténtalo de nuevo."},
	"This Google account is not allowed to register.":           {"Aquest compte de Google no està autoritzat a registrar-se.", "Esta cuenta de Google no está autorizada a registrarse."},
	"Could not sign in. Please try again.":                      {"No s'ha pogut iniciar la sessió. Torna-ho a provar.", "No se ha podido iniciar sesión. Inténtalo de nuevo."},
	"Session creation failed.":                                  {"No s'ha pogut crear la sessió.", "No se ha podido crear la sesión."},
	"Passwords do not match.":                                   {"Les contrasenyes no coincideixen.", "Las contraseñas no coinciden."},
	"New passwords do not match.":                               {"Les contrasenyes noves no coincideixen.", "Las contraseñas nuevas no coinciden."},
	"Current password is incorrect.":                            {"La contrasenya actual és incorrecta.", "La contraseña actual es incorrecta."},
	"Password changed.":                                         {"Contrasenya canviada.", "Contraseña cambiada."},
	"Password set. You can now sign in with your password too.": {"Contrasenya establerta. Ara també pots iniciar sessió amb la contrasenya.", "Contraseña establecida. Ahora también puedes iniciar sesión con la contraseña."},
	"Detailed stats enabled.":                                   {"Estadístiques detallades activades.", "Estadísticas detalladas activadas."},
	"Detailed stats disabled. Only totals are stored.":          {"Estadístiques detallades desactivades. Només es desen els totals.", "Estadísticas detalladas desactivadas. Solo se guardan los totales."},
	"Daily totals (UTC)":                                        {"Totals diaris (UTC)", "Totales diarios (UTC)"},
	"token":                                                     {"testimoni", "token"},
	"tokens":                                                    {"testimonis", "tokens"},
	"For":                                                       {"Per a", "Para"},
}

func normalizeLang(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "ca", "ca-es", "ca_es":
		return "ca"
	case "es", "es-es", "es_es":
		return "es"
	case "en", "en-au", "en_au", "en-gb", "en-us":
		return "en"
	}
	return ""
}

func requestLang(r *http.Request) string {
	if c, err := r.Cookie(langCookie); err == nil {
		if lang := normalizeLang(c.Value); lang != "" {
			return lang
		}
	}
	for _, part := range strings.Split(r.Header.Get("Accept-Language"), ",") {
		tag := strings.TrimSpace(strings.SplitN(part, ";", 2)[0])
		if lang := normalizeLang(tag); lang != "" {
			return lang
		}
	}
	return "en"
}

func tr(lang, key string) string {
	if lang == "ca" {
		if t, ok := i18nDict[key]; ok && t.CA != "" {
			return t.CA
		}
	}
	if lang == "es" {
		if t, ok := i18nDict[key]; ok && t.ES != "" {
			return t.ES
		}
	}
	return key
}

func isTecnoCampusEmail(email string) bool {
	email = strings.ToLower(strings.TrimSpace(email))
	at := strings.LastIndexByte(email, '@')
	if at < 0 {
		return false
	}
	domain := email[at+1:]
	return domain == tecnoCampusDomain || strings.HasSuffix(domain, "."+tecnoCampusDomain)
}

func (s *Server) setLangCookie(w http.ResponseWriter, lang string) {
	http.SetCookie(w, &http.Cookie{
		Name:     langCookie,
		Value:    lang,
		Path:     "/",
		MaxAge:   langCookieMaxAge,
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

// ensureTecnoLanguage switches new TecnoCampus visitors to Catalan unless they
// already picked a language themselves.
func (s *Server) ensureTecnoLanguage(w http.ResponseWriter, r *http.Request, email string) {
	if !isTecnoCampusEmail(email) {
		return
	}
	if c, err := r.Cookie(langCookie); err == nil && normalizeLang(c.Value) != "" {
		return
	}
	s.setLangCookie(w, "ca")
}

func (s *Server) handleLanguage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	lang := normalizeLang(strings.TrimPrefix(r.URL.Path, "/lang/"))
	if lang == "" {
		http.NotFound(w, r)
		return
	}
	s.setLangCookie(w, lang)
	next := r.URL.Query().Get("next")
	if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.ContainsAny(next, "\\\r\n") {
		next = "/"
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) handleI18NJS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	lang := requestLang(r)
	dict := make(map[string]string)
	if lang != "en" {
		for k, v := range i18nDict {
			if lang == "ca" && v.CA != "" {
				dict[k] = v.CA
			} else if lang == "es" && v.ES != "" {
				dict[k] = v.ES
			}
		}
	}
	raw, _ := json.Marshal(dict)
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	fmt.Fprintf(w, "window.PL_LANG=%q;window.PL_I18N=%s;window.t=function(s){return Object.prototype.hasOwnProperty.call(window.PL_I18N,s)?window.PL_I18N[s]:s;};", lang, raw)
}

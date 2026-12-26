package detect

import (
	"regexp"
	"slices"
	"strings"

	"github.com/ProdMask/ProdMask/pkg/model"
)

// NameMatch is what a column name, meta key or JSON key says about its data.
type NameMatch struct {
	Category model.Category
	Words    string         // the words that matched, e.g. "first name"
	Severity model.Severity // zero means the category default
	Mask     string         // "" means the category's
	Note     string
	// Password marks a name that says a password is stored here: values
	// that aren't hashes are then plain text or reversible encryption.
	Password bool
	// system marks the pass of a system one signs in to, as in soap_pass.
	system bool
	// Messages marks text written between people, such as private
	// messages and notifications.
	Messages bool
}

type nameRule struct {
	cat      model.Category
	alts     [][]string // any one of these word sequences must appear in order
	types    typeClass
	exclude  map[string]bool
	tableCtx map[string]bool // for bare words: the table or parent key must suggest people
	exact    bool            // the name must be exactly the alternative
	last     bool            // the alternative must end the name
	headNoun bool            // the context's head noun must be a people word
	msgs     bool            // the context must be about messages between people
	// after holds words that rule a name out only after the alternative:
	// password_field is a form's, field_wifi_password_value a password.
	after map[string]bool
	// ctxExclude holds words of the table or parent keys that rule a name out.
	ctxExclude map[string]bool
	// system holds the words of systems one signs in to: the name must be
	// such a system's (ofSystem).
	system map[string]bool
	// ctxPrefix lets a context word that starts with a tableCtx word count,
	// for tables named with run-together words.
	ctxPrefix bool
	// keepOut keeps the rule's words out of ruleWords, so the splitter,
	// the key-shape guard and labels don't learn them.
	keepOut bool
	sev     model.Severity
	mask    string // "" means the category's; a card's security code has its own
	note    string
}

func words(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

func rule(cat model.Category, types typeClass, alts, exclude string) nameRule {
	r := nameRule{cat: cat, types: types, exclude: words(exclude)}
	for _, a := range strings.Split(alts, "|") {
		if f := strings.Fields(a); len(f) > 0 {
			r.alts = append(r.alts, f)
		}
	}
	return r
}

// Words that turn a column into a flag, counter or setting about the data
// rather than the data itself: email_enabled, phone_count, name_format.
var globalExclude = words("is has flag flags enabled disabled enable disable count cnt total length len size " +
	"limit template templates format formats regex pattern placeholder label labels required visible hidden " +
	"show allow allowed can should exists")

// Words that make an address word name something other than a postal
// address: network and memory addresses, wallets, address books.
const addressExclude = "ip mac email mail wallet contract id ids type types book verified validation valid same default " +
	"hash bitcoin eth url web host server bind listen proxy forwarded remote node peer memory pointer offset register endpoint"

// Words naming tables (or parent JSON keys) that hold people.
var peopleWords = words("user users customer customers member members person persons people contact contacts " +
	"employee employees author authors subscriber subscribers client clients patient patients admin admins " +
	"profile profiles lead leads recipient recipients guest guests staff student students applicant applicants " +
	"candidate candidates owner owners teacher teachers driver drivers buyer buyers seller sellers billing shipping " +
	"sender receiver signer attendee attendees participant participants volunteer volunteers donor donors grid")

// Words of a table, or of the keys above a path, whose last mention says
// what a bare name names: a person (peopleWords), or a thing such as a
// group or a role. Container words say neither and are skipped.
var (
	thingWords = words("group groups role roles type types level levels category categories tag tags status " +
		"permission permissions plan plans product products package packages list lists segment segments tier tiers " +
		"rank ranks title titles template templates rule rules badge badges award awards department departments " +
		"team teams project projects event events plugin plugins extension extensions spec specs widget widgets " +
		"module modules theme themes item items action actions notification notifications company companies " +
		"organization organizations organisation organisations business businesses brand brands store stores shop shops")
	containerWords = words("field fields setting settings option options attribute attributes property properties " +
		"meta metadata data info details extra custom values")
)

// peopleHead reports whether the head noun of a context is a people word:
// the last word that is a people word or a thing word, skipping container
// words. users.name names a person; user_roles.name and the path
// user.groups[].name name things.
func peopleHead(ctx []string) bool {
	for i := len(ctx) - 1; i >= 0; i-- {
		w := ctx[i]
		switch {
		case containerWords[w]:
		case peopleWords[w]:
			return true
		case thingWords[w]:
			return false
		}
	}
	return false
}

// Words that make text a message between people, and pm, which does only
// beside a people or message word (WP Project Manager's wp_pm_tasks isn't).
var (
	messageWords = words("message messages msg msgs privmsgs privatemessages pmtext conversation conversations " +
		"inbox notification notifications notify mail mails ticket tickets chat chats shout shouts shoutbox")
	pmWords = words("pm pms")
)

// msgThings head a table, or the keys above a path, of things that belong
// to messages but aren't written between people: chat_rooms, ticket_types,
// message_folders.
var msgThings = words("type types status statuses category categories priority priorities folder folders " +
	"room rooms channel channels label labels tag tags group groups")

// headWord returns the last word of a context that isn't a number.
func headWord(ctx []string) string {
	for i := len(ctx) - 1; i >= 0; i-- {
		if !isDigits(ctx[i]) {
			return ctx[i]
		}
	}
	return ""
}

// aboutMessages reports whether a name or its context is about messages
// between people.
func aboutMessages(tokens, ctx []string) bool {
	all := append(append([]string(nil), ctx...), tokens...)
	return anyIn(all, messageWords) || (anyIn(all, pmWords) && anyIn(all, peopleWords))
}

// passwordWords reports whether a matched alternative names a password. A
// pass key is a key, as a passkey is.
func passwordWords(alt []string) bool {
	for i, w := range alt {
		if i+1 < len(alt) && alt[i+1] == "key" {
			continue
		}
		switch w {
		case "pass", "password", "passwords", "passphrase", "pw",
			"passwort", "kennwort", "contrasena", "contrase\u00f1a", "senha", "haslo", "has\u0142o", "passe", "motdepasse", "wachtwoord":
			return true
		}
	}
	return false
}

const (
	// ticketOrResult names what has a pass that is no password: a ticket, or
	// a check that was passed.
	ticketOrResult = "event events ticket tickets tests check checks health log logs report reports result results stats"
	// passNot are the words that make a pass such a one: a season pass, a
	// first pass, dkim_pass.
	passNot = "season battle boarding day ski bus guest hall press vip visitor museum city first second third last single multi one two auto " +
		"audit must through rate mark fail hit dkim spf dmarc delivery " + ticketOrResult
)

var (
	// settingWords name a table of settings.
	settingWords = words("settings setting config configs configuration conf options option params")
	// connectionWords name what a system is signed in to, or as.
	connectionWords = words("credentials credential connection connections server servers host hosts account accounts client clients " +
		"provider providers gateway gateways integration integrations service services bind relay relays merchant merchants")
	ticketWords = words("event events ticket tickets")
	// Above a bare pass, what counts passed checks or keeps them too. In a
	// name they say nothing of the kind: db_monitor_pass is a password.
	ticketOrResultWords = words(ticketOrResult + " status monitor metrics history usage audit summary")
	passNotWords        = words(passNot)
	// Systems' words that a ticket's pass or a payment's result has too.
	sharedWords = words("partner payment")
)

// ofSystem reports whether a name that ends in the alternative is a
// system's. The system's word stands right before it (soap_pass), or
// earlier with a word for a connection between (sms_provider_pass,
// ldap_bind_pass). In a table of settings it may stand anywhere before it,
// since a module's or a provider's name often stands between:
// sms/acme/pass. In any other table it may not: mail_dmarc_pass is a
// check's result, and partner or payment alone says too little there: a
// partner_pass can be a ticket, and payment_pass a result. Where the name
// is the alternative alone, what stands above it decides (signedInTo).
func ofSystem(tokens, alt, ctx []string, systems map[string]bool) bool {
	end := len(tokens)
	for end > 0 && isDigits(tokens[end-1]) {
		end--
	}
	before := tokens[:end-len(alt)]
	if len(before) == 0 {
		return signedInTo(ctx, systems)
	}
	last := before[len(before)-1]
	if systems[last] && !sharedWords[last] {
		return true
	}
	return (connectionWords[last] || slices.ContainsFunc(ctx, forSettings)) && anyIn(before, systems) && !anyIn(before, passNotWords)
}

// signedInTo reports whether what stands above a bare pass says it belongs
// to a system one signs in to: a system's word beside another word, for
// settings or for a connection, as in sms_gateways, ftp_servers, and
// wp_options with acme_sms. The pass of partner_events is a ticket, and
// that under acme_api_tests a result.
func signedInTo(ctx []string, systems map[string]bool) bool {
	if anyIn(ctx, ticketOrResultWords) {
		return false
	}
	for _, s := range ctx {
		if !systems[s] {
			continue
		}
		for _, w := range ctx {
			if w != s && (forSettings(w) || connectionWords[w]) {
				return true
			}
		}
	}
	return false
}

// settingsEnds are the words for settings that a table's name may also end
// in with nothing between. A server that keeps names in lower case, as one on
// Windows does by default, makes appSetting appsetting.
var settingsEnds = []string{"setting", "settings", "config", "configuration", "options"}

// reAdOptions is the end of uploadoptions, threadoptions or leadoptions, which
// are options. Any other word in adoptions, such as petadoptions, isn't.
var reAdOptions = regexp.MustCompile(`(?:load|read|lead|head)options$`)

// EndsInSettings reports whether a word of a table's name ends in a word for
// settings, as appsetting does.
func EndsInSettings(w string) bool {
	return (!strings.HasSuffix(w, "adoptions") || reAdOptions.MatchString(w)) &&
		slices.ContainsFunc(settingsEnds, func(end string) bool { return strings.HasSuffix(w, end) })
}

// forSettings reports whether a word above a name says that it is a setting's.
func forSettings(w string) bool { return settingWords[w] || EndsInSettings(w) }

// PeopleWord reports whether a word names people, as users or members do.
func PeopleWord(w string) bool { return peopleWords[w] }

// neverStored is the note on a card's security code.
const neverStored = "card security codes must never be stored (PCI DSS)"

var nameRules = buildRules()

func buildRules() []nameRule {
	const timeWords = "at date time on expires expire expiry expired created updated changed modified sent"
	const userExclude = "attempts " + timeWords + " failed last first ip type url id method provider token key redirect " +
		"page form history after before characters chars charset"
	// Words that describe passwords rather than hold one: how they are
	// hashed, ruled and timed; and, after the password word, who set them
	// and how a page or form shows them (password_page, but page_password).
	const passwordAbout = "type types mode method scheme driver hasher hashing cipher complexity rule rules requirement " +
		"requirements level salt salts pepper iv nonce timestamp ts epoch age timeout ttl duration interval iterations " +
		"rounds cost memory"
	const passwordShown = "page slug protection by color colour background font selector input field class style width " +
		"height icon button"
	paymentWords := words("paypal ipn payment payments transaction transactions txn order orders donation donations " +
		"invoice invoices checkout")
	serviceWords := words("smtp mail ftp sftp ssh db database proxy imap")
	// passSystems are the systems a shop's module signs in to, beside those.
	// carriers and payment are where Magento keeps such modules' settings.
	passSystems := words("smtp mail ftp sftp ssh db database proxy imap pop soap rest ws ldap gateway partner auth sms erp api mysql " +
		"carrier carriers courier payment")
	pwContext := words("login auth password credential credentials account accounts")
	accountWords := words("account accounts login logins")
	for w := range peopleWords {
		pwContext[w], accountWords[w] = true, true
	}
	// Storing a card's security code at all breaks PCI DSS. It's emptied, where a
	// card's other details are kept, and a name that says more, such as
	// cvv_status, is one of those: what a check of the code answered.
	securityCode := func(alts string) nameRule {
		r := rule(model.CatCardMeta, tStr|tSmallInt, alts, "status state result results response resp avs check checks checked "+
			"match matches matched mismatch ok valid validated validation verify verified require requires required optional skip "+
			"attempts tries retry retries present presence provided indicator pass passed fail failed failure failures error errors "+
			"message messages msg reason score type date time text help rule setting settings")
		r.after = words("verification") // card_verification_code is a code
		r.sev, r.mask, r.note = model.SeverityHigh, "null", neverStored
		return r
	}
	const securityCodes = "cvv|cvc|cvv2|cvc2|card security code|cc security code|card verification value|card verification code|" +
		"card verification number"
	// cc_cid is Magento's, card_cvn CyberSource's; a bare cvn is also a car's
	// calibration number.
	const shortCodes = "cc cid|cc cvn|card cvn"
	// apart keeps a rule's words from the key-shape guard: as words it knows,
	// ccv and cid would make a label of the key maria cid.
	apart := func(r nameRule) nameRule {
		r.keepOut = true
		return r
	}
	// numberRule is a rule for number columns, whose words must end the name,
	// but for a trailing number.
	numberRule := func(cat model.Category, types typeClass, alts, exclude string) nameRule {
		r := rule(cat, types, alts, exclude)
		r.last = true
		return r
	}
	// numbered gives each word the ways a column spells its number out:
	// contact_no, contact_number, contact_num.
	numbered := func(names string) string {
		var alts []string
		for _, n := range strings.Split(names, "|") {
			alts = append(alts, n+" no", n+" number", n+" num")
		}
		return strings.Join(alts, "|")
	}
	// ending lets a rule's words only end a name, but for a trailing number.
	ending := func(r nameRule) nameRule {
		r.last = true
		return r
	}
	// Words that make a phone's or a national ID's name say something about it.
	const phoneAbout = "verified verify verification confirmed type code country prefix ext extension " + timeWords +
		" status notification notifications consent theme app device os version model brand optin opt template " +
		"score scores pagescore interactive speed pagespeed menu breakpoint layout width height"
	const idAbout = "type country expiry expires issued verified status exempt class rate rates amount percent included " +
		"inclusive display request requested valid"
	// Names of a phone that don't say phone, and other countries' own names for
	// their national IDs.
	const phoneWords = "landline|land line|contactno|mobileno|cellno|telno|mobno|phno"
	const countryIDs = "aadhaar|aadhar|adhaar|adhar|cnic|dni|curp|cuil|cedula|personnummer|fodselsnummer|tckn|kimlik|" +
		"emirates id|iqama|civil id|nric"
	// A bare contact, cell or mob names other things too.
	morePhones := numbered("contact|cell|mob|ph|gsm|viber") + "|" + phoneWords
	moreIDs := "national identity|" + numbered("nic|nid") + "|" + countryIDs
	// Before the last word they say that the first one is what the column holds:
	// address_as_per_cnic is an address.
	const linking = " per on in from of for by via with"
	// Words that make a secret's name say something about one.
	const secretNot = "count used limit type name " + timeWords + " version enabled ttl lifetime length scope scopes abilities"
	// Words that make a password's name say something about one.
	const passwordNot = "reset token changed change " + timeWords + " policy hint lifetime attempts failures failure strength algo " +
		"algorithm requested nag generate endpoint lost " + passwordAbout
	// The same, and passwordShown's, in German, Spanish, Portuguese, Polish,
	// French and Dutch.
	const foreignPasswordNot = "laenge l\u00e4nge staerke st\u00e4rke gueltigkeit g\u00fcltigkeit ablauf richtlinie regel regeln typ pflicht " +
		"erlaubt vergessen aendern \u00e4ndern geaendert ge\u00e4ndert falsch fehlversuche hinweis " +
		"longitud fortaleza caducidad tipo obligatoria olvidada olvidado recordar recuperar cambiar " +
		"tamanho forca for\u00e7a validade expira obrigatoria obrigat\u00f3ria esqueci esquecida esquecido alterar alterada " +
		"dlugosc d\u0142ugo\u015b\u0107 sila si\u0142a wymagane przypomnij przypomnienie zmiana " +
		"longueur validite validit\u00e9 obligatoire oublie oubli\u00e9 perdu " +
		"lengte sterkte geldigheid verplicht vergeten gewijzigd " +
		"minimum minimo m\u00ednimo minimale maximum maximo m\u00e1ximo maximale"
	const foreignPasswordShown = "seite feld farbe anzeigen pagina p\u00e1gina campo strona pole champ veld " +
		"text texto texte tekst titel titulo titre"
	// What a name says beside a birthday or a birth when it's a setting's or a
	// mail's, and what it says after them when it's a gift's.
	const birthdayAbout = "reminder email sent notification coupon discount min max minimum maximum"
	const birthdayGift = "points point reward rewards bonus message messages"
	rules := []nameRule{
		func() nameRule {
			r := rule(model.CatPasswordHash, tStr|tBin,
				"password|passwords|user pass|pass hash|hashed pass|password hash|encrypted password|pass word",
				passwordNot)
			r.after = words(passwordShown)
			return r
		}(),
		func() nameRule {
			r := rule(model.CatSecret, tStr|tBin|tJSON,
				"secret|secrets|api key|access key|secret key|private key|client secret|consumer secret|consumer key|"+
					"auth key|access token|refresh token|auth token|remember token|reset token|rp token|activation key|"+
					"session token|session tokens|verification token|api token|bearer token|webhook secret|signing secret|"+
					"two factor secret|two factor recovery codes|recovery codes|recovery keys|otp secret|totp secret|mfa secret|"+
					"passphrase|credentials|credential|license key|licence key|token|tokens|salt|smtp pass|mail pass|"+
					"mailserver pass|email pass|app password|application password|login key|api signature|"+
					"ftp pass|sftp pass|ssh pass|db pass|database pass|proxy pass|imap pass|pop pass|api pass|"+
					"twitter ckey|twitter csecret|twitter asecret|twitter atoken",
				secretNot)
			// How long one is good for: reset_token_minutes. Before it they say
			// whose it is, as in opening_hours_api_key.
			r.after = words("minutes hours days seconds")
			return r
		}(),
		func() nameRule {
			// Keys that say in their own name that they are secret.
			r := rule(model.CatSecret, tStr|tBin, "encryption key|shared key", "public")
			r.last, r.keepOut = true, true
			return r
		}(),
		func() nameRule {
			// A passkey, and an application's password written short. A
			// season_pass_key, an in_app_pass and tickets.app_pass are tickets.
			r := rule(model.CatSecret, tStr|tBin, "passkey|pass key|app pass", "in public "+passNot)
			r.last, r.ctxExclude, r.keepOut = true, ticketWords, true
			return r
		}(),
		// pass alone: a person's password (admin.pass), or a service's
		// (smtp.pass), by the words around it. People, accounts and logins
		// come first: mail and FTP servers keep their users' hashes in tables
		// such as ftp_users or smtp_logins, and a service named above a path
		// still makes its pass a secret when the values are judged. A season
		// or battle pass is neither.
		func() nameRule {
			r := rule(model.CatPasswordHash, tStr|tBin, "pass", "")
			r.exact, r.tableCtx = true, accountWords
			return r
		}(),
		func() nameRule {
			r := rule(model.CatSecret, tStr|tBin, "pass", "")
			r.exact, r.tableCtx = true, serviceWords
			return r
		}(),
		func() nameRule {
			r := rule(model.CatPasswordHash, tStr|tBin,
				"admin pass|user pass|client pass|member pass|account pass|login pass|root pass|customer pass", "")
			r.last = true
			return r
		}(),
		func() nameRule {
			// pass as the last word of a name that is a system's, one a shop's
			// module signs in to (ofSystem): soap_pass, sms/general/pass, and
			// a bare pass under acme_sms_settings or in sms_gateways. A word
			// that says which account's may follow it: pass_live. With a word
			// of its own, as event_pass in partner_events, the system above
			// says nothing.
			r := rule(model.CatSecret, tStr|tBin, "pass|pass live|pass prod|pass production|pass test|pass sandbox", "")
			r.last, r.system, r.keepOut = true, passSystems, true
			return r
		}(),
		func() nameRule {
			// A password in German, Spanish, Portuguese, Polish, French and Dutch.
			r := rule(model.CatPasswordHash, tStr|tBin,
				"passwort|kennwort|contrasena|contrase\u00f1a|senha|haslo|has\u0142o|mot de passe|motdepasse|wachtwoord",
				passwordNot+" "+foreignPasswordNot)
			r.after, r.keepOut = words(passwordShown+" "+foreignPasswordShown), true
			return r
		}(),
		func() nameRule {
			// A POST log's newpass and oldpass; a game's current_pass isn't one.
			r := rule(model.CatPasswordHash, tStr|tBin, "new pass|old pass|current pass", "")
			r.last, r.tableCtx = true, pwContext
			return r
		}(),
		rule(model.CatCardNumber, tStr|tBigInt|tNum,
			"card number|cc number|credit card|card num|cc num|pan|ccnum|cardnum|card no|credit card number",
			"last 4 four type brand expiry exp month year holder owner name token hash masked mask bin issuer "+
				"country ss enc"),
		securityCode(securityCodes),
		apart(securityCode(shortCodes)),
		func() nameRule {
			// CCV is a payment company too: ccv_customer_name is a name.
			r := apart(securityCode("ccv|ccv code|ccv number|ccv no|ccv enc|ccv encrypted"))
			r.last = true
			return r
		}(),
		rule(model.CatCardMeta, tStr|tSmallInt, securityCodes, ""),
		apart(rule(model.CatCardMeta, tStr|tSmallInt, shortCodes, "")),
		func() nameRule {
			// Gift, loyalty and customer cards have a card_code too, so it keeps
			// its value.
			r := rule(model.CatCardMeta, tStr|tSmallInt, "card code", "")
			r.sev, r.note = model.SeverityHigh, neverStored
			return r
		}(),
		rule(model.CatCardMeta, tStr|tSmallInt|tBigInt|tEnum,
			"last 4|last four|cc last|card last|cc exp|card exp|card expiry|exp month|exp year|cc type|card type|"+
				"card brand|card bin",
			""),
		rule(model.CatEmail, tStr,
			"email|emails|e mail|mail address",
			"sent send verified verify verification confirmed confirm status type subject body content setting "+
				"settings opt optin notify notification notifications domain valid invalid bounced bounce unsubscribed "+
				"subscribed sync synced "+timeWords+" id ids hash hashed token queue log error errors attempts "+
				"frequency preference preferences consent agreed accepted marketing color colour background image header footer "+
				"heading text"),
		rule(model.CatPhone, tStr|tBigInt|tNum,
			"phone|phones|telephone|tel|mobile|fax|msisdn|cell phone|phone number|mobile number|whatsapp|sms number", phoneAbout),
		// Here these words end the name: company_contact_no is a phone. Where more
		// follows, other kinds come first; see the end of the list.
		apart(ending(rule(model.CatPhone, tStr|tBigInt|tNum, morePhones, phoneAbout+linking))),
		// In an INT, only the words that can't name a count or a flag, as mobile,
		// fax and viber often do there, and only where they end the name, so
		// phone_calls isn't one.
		numberRule(model.CatPhone, tPlainInt,
			"phone|telephone|msisdn|cell phone|"+numbered("phone|telephone|mobile"), phoneAbout),
		apart(numberRule(model.CatPhone, tPlainInt,
			numbered("contact|cell|mob|ph|gsm|viber|tel|fax|whatsapp|landline")+"|"+phoneWords, phoneAbout)),
		rule(model.CatIPAddress, tStr|tInt|tBin|tInet,
			"ip|ip address|ipv4|ipv6|remote addr|remote ip|client ip|x forwarded for|forwarded for|real ip|"+
				"src addr|source addr|client addr|real addr|origin addr|local addr|dst addr|dest addr",
			"country city region location geo whitelist allowlist blacklist blocklist range ranges version type "+
				"lookup rule rules setting settings restriction restrictions"),
		// Hardware identifiers. A bare device_id usually points at a devices
		// table, as user_id points at users, so it isn't one of them.
		rule(model.CatDeviceID, tStr,
			"hwid|hardware id|machine id|device fingerprint|udid|imei|android id|advertising id",
			"type name model os version status "+timeWords),
		rule(model.CatDeviceID, tBigInt, "imei", "type name model os version status "+timeWords),
		rule(model.CatUserAgent, tStr,
			"user agent|http user agent|browser agent|ua string", "type"),
		rule(model.CatWebsite, tStr,
			"user url|website|web site|homepage|home page|author url|personal url|profile url|blog url|"+
				"twitter|facebook|linkedin|instagram",
			"id type enabled title"),
		func() nameRule {
			r := rule(model.CatDateOfBirth, tStr|tDate|tSmallInt,
				"dob|birthday|birth date|date of birth|birth day|born|birth year|date birth|bday|birth month",
				birthdayAbout)
			// Before the word they are a loyalty plugin's name: rewards_birthday is a person's.
			r.after = words(birthdayGift)
			return r
		}(),
		rule(model.CatNationalID, tStr,
			"ssn|social security|national id|national insurance|nin|nino|tax id|tax vat|vat|vat id|vat number|"+
				"tax number|tax code|fiscal code|codice fiscale|passport|passport number|id number|identity number|"+
				"id card|identity card|driver license|drivers license|driving licence|driving license|afm|amka|cpf|cnpj|"+
				"pesel|bsn|nif|nie", idAbout),
		apart(ending(rule(model.CatNationalID, tStr, moreIDs, idAbout+linking))),
		func() nameRule {
			// Only alone: order_id_no is an order's, emp_id_no an employer's.
			r := apart(rule(model.CatNationalID, tStr, "id no|idno", ""))
			r.exact = true
			return r
		}(),
		// As a number, only IDs of digits, and only the words that can't name a
		// reference, as tax_id usually does there, or an amount, as
		// social_security_wages does.
		numberRule(model.CatNationalID, tPlainInt|tBigInt,
			"ssn|"+numbered("ssn")+"|social security|social security number|nin|afm|amka|cpf|cnpj|pesel|bsn", idAbout),
		apart(numberRule(model.CatNationalID, tPlainInt|tBigInt,
			"national id|"+numbered("national id|nic|nid|"+countryIDs)+"|"+countryIDs, idAbout)),
		rule(model.CatBankAccount, tStr|tBigInt,
			"iban|bank account|bank account number|account number|routing number|sort code",
			"type name holder verified country currency status"),
		rule(model.CatPaymentToken, tStr,
			"payment token|gateway token|vault token|card token|stripe id|stripe customer id|stripe customer|"+
				"stripe source id|braintree id|braintree customer id|customer token|payment method token|"+
				"payment method id|billing agreement id|pm id",
			"type "+timeWords),
		// An address word with a component word is that component (city,
		// postcode, country) or not an address at all (status, request);
		// a street word stays a street address (street_name, street_code).
		rule(model.CatAddress, tStr,
			"address|addresses|addr|address line",
			addressExclude+" country city state zip postcode region province county status code name request"),
		rule(model.CatAddress, tStr,
			"street|street address|house number|apartment|apt", addressExclude),
		func() nameRule {
			// line1 and line2 are address lines only inside an address.
			r := rule(model.CatAddress, tStr, "line 1|line 2|line 3", "id ids type item items")
			r.tableCtx = words("address addresses shipping billing delivery postal mailing")
			return r
		}(),
		rule(model.CatPostcode, tStr|tSmallInt,
			"postcode|post code|postal code|zip|zip code|plz|postal",
			"file path url archive download compressed compression type id ids range from to"),
		rule(model.CatCity, tStr,
			"city|town|locality|suburb", "id ids code type list tax"),
		rule(model.CatRegion, tStr,
			"region|province|county|billing state|shipping state|address state|state province",
			"id ids type tax rate rates"),
		rule(model.CatCountry, tStr|tEnum,
			"country|country code|country id|nationality|citizenship",
			"ids phone calling dial currency tax rate allowed specific restrict restricted list type"),
		rule(model.CatGeo, tStr|tNum|tGeo|tJSON,
			"latitude|longitude|lat|lng|lon|geo|geolocation|geo location|coordinates|coords|gps",
			"id ids type radius count zone zones tax code"),
		rule(model.CatGeo, tGeo, "location|geo point|geopoint|position", "id ids type"),
		rule(model.CatPersonName, tStr,
			"first name|last name|middle name|full name|given name|family name|surname|maiden name|fname|lname|"+
				"display name|nick name|real name|screen name|contact name|customer name|billing name|shipping name|"+
				"recipient name|receiver name|sender name|author name|card holder|cardholder name|cc owner|card owner|"+
				"account holder|comment author|contact person|patient name|guest name|attendee name",
			"id ids field order type url slug email ip agent"),
		// The name on an address: always on a shipping or billing one, and
		// on a bare address_name only in payment data such as PayPal IPN,
		// since elsewhere it may be a label such as "Home".
		rule(model.CatPersonName, tStr,
			"billing address name|shipping address name|delivery address name|recipient address name", "id ids type"),
		func() nameRule {
			// A table named with one run-together word, such as paypalsales, is payment data too.
			r := rule(model.CatPersonName, tStr, "address name", "id ids type")
			r.tableCtx, r.ctxPrefix = paymentWords, true
			return r
		}(),
		func() nameRule {
			r := rule(model.CatPersonName, tStr, "name|names", "")
			r.exact, r.headNoun = true, true
			return r
		}(),
		rule(model.CatUsername, tStr,
			"user name|user login|login name|nice name|account name|summoner name|player name|gamer tag|gamertag",
			userExclude),
		func() nameRule {
			// IPB's members_seo_name is a slug of the display name.
			r := rule(model.CatUsername, tStr, "seo name", userExclude)
			r.tableCtx = peopleWords
			return r
		}(),
		func() nameRule {
			// A bare "login" is a username only at the end, as in
			// smtp_login; login_align and login_btn_word set up a form.
			r := rule(model.CatUsername, tStr, "login", userExclude)
			r.last = true
			return r
		}(),
		rule(model.CatGender, tStr|tSmallInt|tEnum, "gender|sex", "options list"),
		rule(model.CatCompany, tStr,
			"company|company name|organisation|organization|employer|business name|org name",
			"id ids type code number vat tax registration logo url policy privacy tos terms signature note notes"),
		rule(model.CatSessionData, tStr|tBin|tJSON,
			"session data|session value|session payload|session",
			"id ids key "+timeWords+" name lifetime handler"),
		rule(model.CatFreeText, tStr,
			"comment|comments|customer note|note|notes|message|messages|remarks|feedback|review text|review|"+
				"inquiry|enquiry|bio|biography|about me|signature",
			"id ids type status "+timeWords+" notify notification approved parent karma subject"),
		func() nameRule {
			// The text of messages between people: private messages,
			// notifications, mail and tickets, but not their templates.
			// Vendor news feeds (Magento's adminnotification_inbox,
			// AbanteCart's ant_messages), menus and notification specs
			// aren't written by people to people either.
			// Nor are the types, statuses and categories of tickets, or a
			// message's content_type, post_status or msg_post_key.
			const notWritten = "template templates form forms setting settings option options config language languages " +
				"lang translation translations phrase phrases label labels newsletter newsletters campaign campaigns " +
				"bulk mass adminnotification ant menu menus nav spec specs"
			r := rule(model.CatFreeText, tStr, "text|title|subject|body|content|post",
				notWritten+" id ids type types status key "+timeWords)
			r.msgs, r.ctxExclude = true, words(notWritten+" type types status statuses category categories")
			return r
		}(),
		// Last, so "recipient name" stays a name and "recipient message" free text.
		rule(model.CatEmail, tStr, "recipient|recipients", "name names type types id ids count role roles"),
		// After every other rule, so a name one of them knows keeps its
		// category (ip_webhook, email_webhook). A webhook's URL may carry a
		// token, or be the site's own callback, so it's medium.
		func() nameRule {
			r := rule(model.CatSecret, tStr|tBin|tJSON, "webhook|webhooks|webhook url|webhook urls|webhook uri|hook url",
				"use send sent trigger triggered last")
			r.last, r.keepOut, r.sev = true, true, model.SeverityMedium
			return r
		}(),
		func() nameRule {
			// Paddle Classic's vendor_auth_code, and PHP_AUTH_PW in logged
			// $_SERVER arrays, judged as a password.
			r := rule(model.CatSecret, tStr|tBin|tJSON, "vendor auth code|auth pw", "use send sent trigger triggered last")
			r.last, r.keepOut = true, true
			return r
		}(),
		// A birth beside other words is a place, a rate or a weight as often,
		// but not in a column of dates. Alone, in text, the values settle it;
		// as a number it's often a count.
		func() nameRule {
			r := rule(model.CatDateOfBirth, tDate, "birth", "certificate cert "+birthdayAbout+" "+timeWords)
			r.after = words(birthdayGift)
			return r
		}(),
		func() nameRule {
			r := rule(model.CatDateOfBirth, tStr, "birth", "")
			r.exact = true
			return r
		}(),
		// The same words anywhere in a name, once no other kind of data claims it:
		// cnic_address is an address, contact_no_note a note.
		apart(rule(model.CatPhone, tStr|tBigInt|tNum, morePhones, phoneAbout)),
		apart(rule(model.CatNationalID, tStr, moreIDs, idAbout)),
		// A bare gsm or viber is a phone only at the end: viber_username is a
		// login.
		apart(ending(rule(model.CatPhone, tStr|tBigInt|tNum, "gsm|viber", phoneAbout))),
	}
	return rules
}

// match returns the longest alternative found in tokens, so "country id"
// wins over "country" for country_id.
func (r *nameRule) match(tokens []string) []string {
	var best []string
	for _, alt := range r.alts {
		if r.exact && len(alt) != len(tokens) {
			continue
		}
		if r.last {
			end := len(tokens)
			for end > 0 && isDigits(tokens[end-1]) {
				end-- // smtp_login_2 still ends in login
			}
			if len(alt) > end || !hasSeq(tokens[end-len(alt):end], alt) {
				continue
			}
		}
		if len(alt) > len(best) && hasSeq(tokens, alt) {
			best = alt
		}
	}
	return best
}

func hasSeq(tokens, seq []string) bool { return seqEnd(tokens, seq) >= 0 }

// seqEnd returns the index just past the first place seq appears in
// tokens, or -1.
func seqEnd(tokens, seq []string) int {
	for i := 0; i+len(seq) <= len(tokens); i++ {
		ok := true
		for j := range seq {
			if tokens[i+j] != seq[j] {
				ok = false
				break
			}
		}
		if ok {
			return i + len(seq)
		}
	}
	return -1
}

func anyIn(tokens []string, set map[string]bool) bool {
	for _, t := range tokens {
		if set[t] {
			return true
		}
	}
	return false
}

// anyPrefix reports whether a token starts with one of the words in set.
func anyPrefix(tokens []string, set map[string]bool) bool {
	for _, t := range tokens {
		for w := range set {
			if len(t) > len(w) && strings.HasPrefix(t, w) {
				return true
			}
		}
	}
	return false
}

var idWords = words("id ids uuid guid")

// IDName reports whether a name ends in id, uuid or guid.
func IDName(name string) bool {
	ts := Tokens(name)
	return len(ts) > 0 && idWords[ts[len(ts)-1]]
}

// MatchName applies the naming rules to the words of a column name or key.
// ctx holds the words of the table name (or parent JSON keys); tc is the
// column's type class. It returns nil when the name says nothing.
func MatchName(tokens, ctx []string, tc typeClass) *NameMatch {
	if len(tokens) == 0 || anyIn(tokens, globalExclude) {
		return nil
	}
	idLike := idWords[tokens[len(tokens)-1]]
	for i := range nameRules {
		r := &nameRules[i]
		if r.types&tc == 0 || anyIn(tokens, r.exclude) || anyIn(ctx, r.ctxExclude) {
			continue
		}
		alt := r.match(tokens)
		if alt == nil || (r.after != nil && anyIn(tokens[seqEnd(tokens, alt):], r.after)) {
			continue
		}
		if idLike && !idWords[alt[len(alt)-1]] {
			if tc&tInt != 0 {
				return nil // an integer *_id column is a reference, not data
			}
			continue
		}
		if r.tableCtx != nil && !anyIn(ctx, r.tableCtx) && !(r.ctxPrefix && anyPrefix(ctx, r.tableCtx)) {
			continue
		}
		if r.system != nil && !ofSystem(tokens, alt, ctx, r.system) {
			continue
		}
		if (r.headNoun && !peopleHead(ctx)) || (r.msgs && (!aboutMessages(tokens, ctx) || msgThings[headWord(ctx)])) {
			continue
		}
		return &NameMatch{Category: r.cat, Words: strings.Join(alt, " "), Severity: r.sev, Mask: r.mask, Note: r.note,
			Password: passwordWords(alt), system: r.system != nil, Messages: r.msgs}
	}
	return nil
}

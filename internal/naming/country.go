package naming

import "strings"

// Non-country labels and codes used by geo enrichment. Real countries use
// their ISO 3166-1 alpha-2 code; these synthetic codes keep a separate
// sequence counter and render as "--" in display names.
const (
	CodeUnknown    = "UNKNOWN"
	CodePrivate    = "PRIVATE"
	CodeUnresolved = "UNRESOLVED"
	CodeMulti      = "MULTI"

	LabelUnknown    = "未知"
	LabelPrivate    = "内网"
	LabelUnresolved = "未解析"
	LabelMulti      = "多地区"

	// DisplayCodeNone is shown for every non-country category.
	DisplayCodeNone = "--"
)

// Country is one row of the static ISO 3166-1 table.
type Country struct {
	Alpha2  string
	Alpha3  string
	NameZh  string
	NameEn  string
	SortKey string
}

func newCountry(alpha2, alpha3, nameZh, nameEn string) Country {
	return Country{
		Alpha2:  alpha2,
		Alpha3:  alpha3,
		NameZh:  nameZh,
		NameEn:  nameEn,
		SortKey: alpha2,
	}
}

// countryList holds all 249 officially assigned ISO 3166-1 alpha-2 entries.
// Names are the short CLDR/ISO forms; sort keys default to alpha2.
var countryList = []Country{
	newCountry("AD", "AND", "安道尔", "Andorra"),
	newCountry("AE", "ARE", "阿联酋", "United Arab Emirates"),
	newCountry("AF", "AFG", "阿富汗", "Afghanistan"),
	newCountry("AG", "ATG", "安提瓜和巴布达", "Antigua and Barbuda"),
	newCountry("AI", "AIA", "安圭拉", "Anguilla"),
	newCountry("AL", "ALB", "阿尔巴尼亚", "Albania"),
	newCountry("AM", "ARM", "亚美尼亚", "Armenia"),
	newCountry("AO", "AGO", "安哥拉", "Angola"),
	newCountry("AQ", "ATA", "南极洲", "Antarctica"),
	newCountry("AR", "ARG", "阿根廷", "Argentina"),
	newCountry("AS", "ASM", "美属萨摩亚", "American Samoa"),
	newCountry("AT", "AUT", "奥地利", "Austria"),
	newCountry("AU", "AUS", "澳大利亚", "Australia"),
	newCountry("AW", "ABW", "阿鲁巴", "Aruba"),
	newCountry("AX", "ALA", "奥兰群岛", "Åland Islands"),
	newCountry("AZ", "AZE", "阿塞拜疆", "Azerbaijan"),
	newCountry("BA", "BIH", "波黑", "Bosnia and Herzegovina"),
	newCountry("BB", "BRB", "巴巴多斯", "Barbados"),
	newCountry("BD", "BGD", "孟加拉国", "Bangladesh"),
	newCountry("BE", "BEL", "比利时", "Belgium"),
	newCountry("BF", "BFA", "布基纳法索", "Burkina Faso"),
	newCountry("BG", "BGR", "保加利亚", "Bulgaria"),
	newCountry("BH", "BHR", "巴林", "Bahrain"),
	newCountry("BI", "BDI", "布隆迪", "Burundi"),
	newCountry("BJ", "BEN", "贝宁", "Benin"),
	newCountry("BL", "BLM", "圣巴泰勒米", "Saint Barthélemy"),
	newCountry("BM", "BMU", "百慕大", "Bermuda"),
	newCountry("BN", "BRN", "文莱", "Brunei"),
	newCountry("BO", "BOL", "玻利维亚", "Bolivia"),
	newCountry("BQ", "BES", "荷兰加勒比区", "Caribbean Netherlands"),
	newCountry("BR", "BRA", "巴西", "Brazil"),
	newCountry("BS", "BHS", "巴哈马", "Bahamas"),
	newCountry("BT", "BTN", "不丹", "Bhutan"),
	newCountry("BV", "BVT", "布韦岛", "Bouvet Island"),
	newCountry("BW", "BWA", "博茨瓦纳", "Botswana"),
	newCountry("BY", "BLR", "白俄罗斯", "Belarus"),
	newCountry("BZ", "BLZ", "伯利兹", "Belize"),
	newCountry("CA", "CAN", "加拿大", "Canada"),
	newCountry("CC", "CCK", "科科斯群岛", "Cocos (Keeling) Islands"),
	newCountry("CD", "COD", "刚果（金）", "DR Congo"),
	newCountry("CF", "CAF", "中非", "Central African Republic"),
	newCountry("CG", "COG", "刚果（布）", "Republic of the Congo"),
	newCountry("CH", "CHE", "瑞士", "Switzerland"),
	newCountry("CI", "CIV", "科特迪瓦", "Côte d'Ivoire"),
	newCountry("CK", "COK", "库克群岛", "Cook Islands"),
	newCountry("CL", "CHL", "智利", "Chile"),
	newCountry("CM", "CMR", "喀麦隆", "Cameroon"),
	newCountry("CN", "CHN", "中国", "China"),
	newCountry("CO", "COL", "哥伦比亚", "Colombia"),
	newCountry("CR", "CRI", "哥斯达黎加", "Costa Rica"),
	newCountry("CU", "CUB", "古巴", "Cuba"),
	newCountry("CV", "CPV", "佛得角", "Cabo Verde"),
	newCountry("CW", "CUW", "库拉索", "Curaçao"),
	newCountry("CX", "CXR", "圣诞岛", "Christmas Island"),
	newCountry("CY", "CYP", "塞浦路斯", "Cyprus"),
	newCountry("CZ", "CZE", "捷克", "Czechia"),
	newCountry("DE", "DEU", "德国", "Germany"),
	newCountry("DJ", "DJI", "吉布提", "Djibouti"),
	newCountry("DK", "DNK", "丹麦", "Denmark"),
	newCountry("DM", "DMA", "多米尼克", "Dominica"),
	newCountry("DO", "DOM", "多米尼加", "Dominican Republic"),
	newCountry("DZ", "DZA", "阿尔及利亚", "Algeria"),
	newCountry("EC", "ECU", "厄瓜多尔", "Ecuador"),
	newCountry("EE", "EST", "爱沙尼亚", "Estonia"),
	newCountry("EG", "EGY", "埃及", "Egypt"),
	newCountry("EH", "ESH", "西撒哈拉", "Western Sahara"),
	newCountry("ER", "ERI", "厄立特里亚", "Eritrea"),
	newCountry("ES", "ESP", "西班牙", "Spain"),
	newCountry("ET", "ETH", "埃塞俄比亚", "Ethiopia"),
	newCountry("FI", "FIN", "芬兰", "Finland"),
	newCountry("FJ", "FJI", "斐济", "Fiji"),
	newCountry("FK", "FLK", "福克兰群岛", "Falkland Islands"),
	newCountry("FM", "FSM", "密克罗尼西亚", "Micronesia"),
	newCountry("FO", "FRO", "法罗群岛", "Faroe Islands"),
	newCountry("FR", "FRA", "法国", "France"),
	newCountry("GA", "GAB", "加蓬", "Gabon"),
	newCountry("GB", "GBR", "英国", "United Kingdom"),
	newCountry("GD", "GRD", "格林纳达", "Grenada"),
	newCountry("GE", "GEO", "格鲁吉亚", "Georgia"),
	newCountry("GF", "GUF", "法属圭亚那", "French Guiana"),
	newCountry("GG", "GGY", "根西", "Guernsey"),
	newCountry("GH", "GHA", "加纳", "Ghana"),
	newCountry("GI", "GIB", "直布罗陀", "Gibraltar"),
	newCountry("GL", "GRL", "格陵兰", "Greenland"),
	newCountry("GM", "GMB", "冈比亚", "Gambia"),
	newCountry("GN", "GIN", "几内亚", "Guinea"),
	newCountry("GP", "GLP", "瓜德罗普", "Guadeloupe"),
	newCountry("GQ", "GNQ", "赤道几内亚", "Equatorial Guinea"),
	newCountry("GR", "GRC", "希腊", "Greece"),
	newCountry("GS", "SGS", "南乔治亚和南桑威奇群岛", "South Georgia and the South Sandwich Islands"),
	newCountry("GT", "GTM", "危地马拉", "Guatemala"),
	newCountry("GU", "GUM", "关岛", "Guam"),
	newCountry("GW", "GNB", "几内亚比绍", "Guinea-Bissau"),
	newCountry("GY", "GUY", "圭亚那", "Guyana"),
	newCountry("HK", "HKG", "香港", "Hong Kong"),
	newCountry("HM", "HMD", "赫德岛和麦克唐纳群岛", "Heard Island and McDonald Islands"),
	newCountry("HN", "HND", "洪都拉斯", "Honduras"),
	newCountry("HR", "HRV", "克罗地亚", "Croatia"),
	newCountry("HT", "HTI", "海地", "Haiti"),
	newCountry("HU", "HUN", "匈牙利", "Hungary"),
	newCountry("ID", "IDN", "印度尼西亚", "Indonesia"),
	newCountry("IE", "IRL", "爱尔兰", "Ireland"),
	newCountry("IL", "ISR", "以色列", "Israel"),
	newCountry("IM", "IMN", "马恩岛", "Isle of Man"),
	newCountry("IN", "IND", "印度", "India"),
	newCountry("IO", "IOT", "英属印度洋领地", "British Indian Ocean Territory"),
	newCountry("IQ", "IRQ", "伊拉克", "Iraq"),
	newCountry("IR", "IRN", "伊朗", "Iran"),
	newCountry("IS", "ISL", "冰岛", "Iceland"),
	newCountry("IT", "ITA", "意大利", "Italy"),
	newCountry("JE", "JEY", "泽西", "Jersey"),
	newCountry("JM", "JAM", "牙买加", "Jamaica"),
	newCountry("JO", "JOR", "约旦", "Jordan"),
	newCountry("JP", "JPN", "日本", "Japan"),
	newCountry("KE", "KEN", "肯尼亚", "Kenya"),
	newCountry("KG", "KGZ", "吉尔吉斯斯坦", "Kyrgyzstan"),
	newCountry("KH", "KHM", "柬埔寨", "Cambodia"),
	newCountry("KI", "KIR", "基里巴斯", "Kiribati"),
	newCountry("KM", "COM", "科摩罗", "Comoros"),
	newCountry("KN", "KNA", "圣基茨和尼维斯", "Saint Kitts and Nevis"),
	newCountry("KP", "PRK", "朝鲜", "North Korea"),
	newCountry("KR", "KOR", "韩国", "South Korea"),
	newCountry("KW", "KWT", "科威特", "Kuwait"),
	newCountry("KY", "CYM", "开曼群岛", "Cayman Islands"),
	newCountry("KZ", "KAZ", "哈萨克斯坦", "Kazakhstan"),
	newCountry("LA", "LAO", "老挝", "Laos"),
	newCountry("LB", "LBN", "黎巴嫩", "Lebanon"),
	newCountry("LC", "LCA", "圣卢西亚", "Saint Lucia"),
	newCountry("LI", "LIE", "列支敦士登", "Liechtenstein"),
	newCountry("LK", "LKA", "斯里兰卡", "Sri Lanka"),
	newCountry("LR", "LBR", "利比里亚", "Liberia"),
	newCountry("LS", "LSO", "莱索托", "Lesotho"),
	newCountry("LT", "LTU", "立陶宛", "Lithuania"),
	newCountry("LU", "LUX", "卢森堡", "Luxembourg"),
	newCountry("LV", "LVA", "拉脱维亚", "Latvia"),
	newCountry("LY", "LBY", "利比亚", "Libya"),
	newCountry("MA", "MAR", "摩洛哥", "Morocco"),
	newCountry("MC", "MCO", "摩纳哥", "Monaco"),
	newCountry("MD", "MDA", "摩尔多瓦", "Moldova"),
	newCountry("ME", "MNE", "黑山", "Montenegro"),
	newCountry("MF", "MAF", "法属圣马丁", "Saint Martin"),
	newCountry("MG", "MDG", "马达加斯加", "Madagascar"),
	newCountry("MH", "MHL", "马绍尔群岛", "Marshall Islands"),
	newCountry("MK", "MKD", "北马其顿", "North Macedonia"),
	newCountry("ML", "MLI", "马里", "Mali"),
	newCountry("MM", "MMR", "缅甸", "Myanmar"),
	newCountry("MN", "MNG", "蒙古", "Mongolia"),
	newCountry("MO", "MAC", "澳门", "Macao"),
	newCountry("MP", "MNP", "北马里亚纳群岛", "Northern Mariana Islands"),
	newCountry("MQ", "MTQ", "马提尼克", "Martinique"),
	newCountry("MR", "MRT", "毛里塔尼亚", "Mauritania"),
	newCountry("MS", "MSR", "蒙特塞拉特", "Montserrat"),
	newCountry("MT", "MLT", "马耳他", "Malta"),
	newCountry("MU", "MUS", "毛里求斯", "Mauritius"),
	newCountry("MV", "MDV", "马尔代夫", "Maldives"),
	newCountry("MW", "MWI", "马拉维", "Malawi"),
	newCountry("MX", "MEX", "墨西哥", "Mexico"),
	newCountry("MY", "MYS", "马来西亚", "Malaysia"),
	newCountry("MZ", "MOZ", "莫桑比克", "Mozambique"),
	newCountry("NA", "NAM", "纳米比亚", "Namibia"),
	newCountry("NC", "NCL", "新喀里多尼亚", "New Caledonia"),
	newCountry("NE", "NER", "尼日尔", "Niger"),
	newCountry("NF", "NFK", "诺福克岛", "Norfolk Island"),
	newCountry("NG", "NGA", "尼日利亚", "Nigeria"),
	newCountry("NI", "NIC", "尼加拉瓜", "Nicaragua"),
	newCountry("NL", "NLD", "荷兰", "Netherlands"),
	newCountry("NO", "NOR", "挪威", "Norway"),
	newCountry("NP", "NPL", "尼泊尔", "Nepal"),
	newCountry("NR", "NRU", "瑙鲁", "Nauru"),
	newCountry("NU", "NIU", "纽埃", "Niue"),
	newCountry("NZ", "NZL", "新西兰", "New Zealand"),
	newCountry("OM", "OMN", "阿曼", "Oman"),
	newCountry("PA", "PAN", "巴拿马", "Panama"),
	newCountry("PE", "PER", "秘鲁", "Peru"),
	newCountry("PF", "PYF", "法属波利尼西亚", "French Polynesia"),
	newCountry("PG", "PNG", "巴布亚新几内亚", "Papua New Guinea"),
	newCountry("PH", "PHL", "菲律宾", "Philippines"),
	newCountry("PK", "PAK", "巴基斯坦", "Pakistan"),
	newCountry("PL", "POL", "波兰", "Poland"),
	newCountry("PM", "SPM", "圣皮埃尔和密克隆", "Saint Pierre and Miquelon"),
	newCountry("PN", "PCN", "皮特凯恩群岛", "Pitcairn Islands"),
	newCountry("PR", "PRI", "波多黎各", "Puerto Rico"),
	newCountry("PS", "PSE", "巴勒斯坦", "Palestine"),
	newCountry("PT", "PRT", "葡萄牙", "Portugal"),
	newCountry("PW", "PLW", "帕劳", "Palau"),
	newCountry("PY", "PRY", "巴拉圭", "Paraguay"),
	newCountry("QA", "QAT", "卡塔尔", "Qatar"),
	newCountry("RE", "REU", "留尼汪", "Réunion"),
	newCountry("RO", "ROU", "罗马尼亚", "Romania"),
	newCountry("RS", "SRB", "塞尔维亚", "Serbia"),
	newCountry("RU", "RUS", "俄罗斯", "Russia"),
	newCountry("RW", "RWA", "卢旺达", "Rwanda"),
	newCountry("SA", "SAU", "沙特阿拉伯", "Saudi Arabia"),
	newCountry("SB", "SLB", "所罗门群岛", "Solomon Islands"),
	newCountry("SC", "SYC", "塞舌尔", "Seychelles"),
	newCountry("SD", "SDN", "苏丹", "Sudan"),
	newCountry("SE", "SWE", "瑞典", "Sweden"),
	newCountry("SG", "SGP", "新加坡", "Singapore"),
	newCountry("SH", "SHN", "圣赫勒拿", "Saint Helena"),
	newCountry("SI", "SVN", "斯洛文尼亚", "Slovenia"),
	newCountry("SJ", "SJM", "斯瓦尔巴和扬马延", "Svalbard and Jan Mayen"),
	newCountry("SK", "SVK", "斯洛伐克", "Slovakia"),
	newCountry("SL", "SLE", "塞拉利昂", "Sierra Leone"),
	newCountry("SM", "SMR", "圣马力诺", "San Marino"),
	newCountry("SN", "SEN", "塞内加尔", "Senegal"),
	newCountry("SO", "SOM", "索马里", "Somalia"),
	newCountry("SR", "SUR", "苏里南", "Suriname"),
	newCountry("SS", "SSD", "南苏丹", "South Sudan"),
	newCountry("ST", "STP", "圣多美和普林西比", "São Tomé and Príncipe"),
	newCountry("SV", "SLV", "萨尔瓦多", "El Salvador"),
	newCountry("SX", "SXM", "荷属圣马丁", "Sint Maarten"),
	newCountry("SY", "SYR", "叙利亚", "Syria"),
	newCountry("SZ", "SWZ", "斯威士兰", "Eswatini"),
	newCountry("TC", "TCA", "特克斯和凯科斯群岛", "Turks and Caicos Islands"),
	newCountry("TD", "TCD", "乍得", "Chad"),
	newCountry("TF", "ATF", "法属南部领地", "French Southern Territories"),
	newCountry("TG", "TGO", "多哥", "Togo"),
	newCountry("TH", "THA", "泰国", "Thailand"),
	newCountry("TJ", "TJK", "塔吉克斯坦", "Tajikistan"),
	newCountry("TK", "TKL", "托克劳", "Tokelau"),
	newCountry("TL", "TLS", "东帝汶", "Timor-Leste"),
	newCountry("TM", "TKM", "土库曼斯坦", "Turkmenistan"),
	newCountry("TN", "TUN", "突尼斯", "Tunisia"),
	newCountry("TO", "TON", "汤加", "Tonga"),
	newCountry("TR", "TUR", "土耳其", "Türkiye"),
	newCountry("TT", "TTO", "特立尼达和多巴哥", "Trinidad and Tobago"),
	newCountry("TV", "TUV", "图瓦卢", "Tuvalu"),
	newCountry("TW", "TWN", "台湾", "Taiwan"),
	newCountry("TZ", "TZA", "坦桑尼亚", "Tanzania"),
	newCountry("UA", "UKR", "乌克兰", "Ukraine"),
	newCountry("UG", "UGA", "乌干达", "Uganda"),
	newCountry("UM", "UMI", "美国本土外小岛屿", "U.S. Minor Outlying Islands"),
	newCountry("US", "USA", "美国", "United States"),
	newCountry("UY", "URY", "乌拉圭", "Uruguay"),
	newCountry("UZ", "UZB", "乌兹别克斯坦", "Uzbekistan"),
	newCountry("VA", "VAT", "梵蒂冈", "Vatican City"),
	newCountry("VC", "VCT", "圣文森特和格林纳丁斯", "Saint Vincent and the Grenadines"),
	newCountry("VE", "VEN", "委内瑞拉", "Venezuela"),
	newCountry("VG", "VGB", "英属维尔京群岛", "British Virgin Islands"),
	newCountry("VI", "VIR", "美属维尔京群岛", "U.S. Virgin Islands"),
	newCountry("VN", "VNM", "越南", "Vietnam"),
	newCountry("VU", "VUT", "瓦努阿图", "Vanuatu"),
	newCountry("WF", "WLF", "瓦利斯和富图纳", "Wallis and Futuna"),
	newCountry("WS", "WSM", "萨摩亚", "Samoa"),
	newCountry("YE", "YEM", "也门", "Yemen"),
	newCountry("YT", "MYT", "马约特", "Mayotte"),
	newCountry("ZA", "ZAF", "南非", "South Africa"),
	newCountry("ZM", "ZMB", "赞比亚", "Zambia"),
	newCountry("ZW", "ZWE", "津巴布韦", "Zimbabwe"),
}

var countryByAlpha2 = func() map[string]Country {
	index := make(map[string]Country, len(countryList))
	for _, country := range countryList {
		index[country.Alpha2] = country
	}
	return index
}()

// Countries returns a copy of the static country table ordered by alpha2.
func Countries() []Country {
	out := make([]Country, len(countryList))
	copy(out, countryList)
	return out
}

// NormalizeCountryCode trims and uppercases a code, maps the common UK/EL
// aliases to GB/GR and returns "" for empty, A1 and unknown codes. The
// synthetic non-country codes are preserved.
func NormalizeCountryCode(code string) string {
	normalized := strings.ToUpper(strings.TrimSpace(code))
	switch normalized {
	case "", "A1":
		return ""
	case "UK":
		normalized = "GB"
	case "EL":
		normalized = "GR"
	}
	if isSpecialCode(normalized) {
		return normalized
	}
	if _, ok := countryByAlpha2[normalized]; !ok {
		return ""
	}
	return normalized
}

func isSpecialCode(code string) bool {
	switch code {
	case CodeUnknown, CodePrivate, CodeUnresolved, CodeMulti:
		return true
	}
	return false
}

// CountryByAlpha2 looks up a country after normalization. It only returns
// real ISO countries; synthetic codes are not found.
func CountryByAlpha2(code string) (Country, bool) {
	country, ok := countryByAlpha2[NormalizeCountryCode(code)]
	return country, ok
}

// FlagEmoji maps an ISO alpha-2 code to its regional-indicator flag. Empty,
// A1, alpha-3 and unknown codes return "".
func FlagEmoji(code string) string {
	normalized := NormalizeCountryCode(code)
	if len(normalized) != 2 {
		return ""
	}
	if _, ok := countryByAlpha2[normalized]; !ok {
		return ""
	}
	var b strings.Builder
	b.Grow(8)
	for _, r := range normalized {
		b.WriteRune(0x1F1E6 + (r - 'A'))
	}
	return b.String()
}

// Flag returns the flag used in display names. Non-country categories get a
// fixed symbol; unknown codes return "".
func Flag(code string) string {
	switch NormalizeCountryCode(code) {
	case CodeUnknown:
		return "🌐"
	case CodePrivate:
		return "🏠"
	case CodeUnresolved:
		return "❔"
	case CodeMulti:
		return "🌐"
	}
	return FlagEmoji(code)
}

// CountryName returns the short Chinese name, the label for a non-country
// category, or "" for unknown input.
func CountryName(code string) string {
	normalized := NormalizeCountryCode(code)
	switch normalized {
	case CodeUnknown:
		return LabelUnknown
	case CodePrivate:
		return LabelPrivate
	case CodeUnresolved:
		return LabelUnresolved
	case CodeMulti:
		return LabelMulti
	}
	country, ok := countryByAlpha2[normalized]
	if !ok {
		return ""
	}
	return country.NameZh
}

// CountryNameEn returns the English name, the label for a non-country
// category, or "" for unknown input.
func CountryNameEn(code string) string {
	normalized := NormalizeCountryCode(code)
	switch normalized {
	case CodeUnknown:
		return "Unknown"
	case CodePrivate:
		return "Private"
	case CodeUnresolved:
		return "Unresolved"
	case CodeMulti:
		return "Multi-region"
	}
	country, ok := countryByAlpha2[normalized]
	if !ok {
		return ""
	}
	return country.NameEn
}

// DisplayCode returns the code shown in a node name. Every non-country
// category renders as "--".
func DisplayCode(code string) string {
	normalized := NormalizeCountryCode(code)
	if normalized == "" || isSpecialCode(normalized) {
		return DisplayCodeNone
	}
	return normalized
}

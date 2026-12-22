"""
Technology fingerprint database.

Each key is a technology name. Values can contain:
    headers  - dict of {header_name: regex_pattern}  (any match triggers)
    cookies  - list of regex patterns against all Set-Cookie values
    html     - list of regex patterns against the response body
    meta     - regex against <meta name="generator"> content
    implies  - list of tech names implied when this tech is detected
"""
from __future__ import annotations

FINGERPRINTS: dict[str, dict] = {
    # =========================================================================
    # WEB SERVERS
    # =========================================================================
    "Nginx": {
        "headers": {"server": r"\bnginx\b"},
    },
    "Apache": {
        "headers": {"server": r"\bApache\b"},
    },
    "Apache Tomcat": {
        "headers": {"server": r"Apache-Coyote|Apache Tomcat"},
    },
    "IIS": {
        "headers": {"server": r"Microsoft-IIS"},
    },
    "LiteSpeed": {
        "headers": {"server": r"LiteSpeed"},
    },
    "Caddy": {
        "headers": {"server": r"\bCaddy\b"},
    },
    "OpenResty": {
        "headers": {"server": r"openresty"},
    },
    "Traefik": {
        "headers": {"server": r"Traefik"},
    },
    "HAProxy": {
        "headers": {"server": r"HAProxy"},
    },
    "Kestrel": {
        "headers": {"server": r"Kestrel"},
    },
    "Gunicorn": {
        "headers": {"server": r"gunicorn"},
    },
    "Uvicorn": {
        "headers": {"server": r"uvicorn"},
    },
    "Cowboy": {
        "headers": {"server": r"Cowboy"},
    },

    # =========================================================================
    # CDN / EDGE / PROXY
    # =========================================================================
    "Cloudflare": {
        "headers": {"server": r"cloudflare", "cf-ray": r".+"},
    },
    "Amazon CloudFront": {
        "headers": {"x-amz-cf-id": r".+", "x-amz-cf-pop": r".+", "via": r"cloudfront"},
    },
    "Fastly": {
        "headers": {"x-served-by": r"cache-", "x-fastly-request-id": r".+"},
    },
    "Akamai": {
        "headers": {"x-akamai-transformed": r".+", "x-akamai-request-id": r".+"},
    },
    "Varnish": {
        "headers": {"x-varnish": r"\d+", "via": r"\d+\.\d+\s+varnish"},
    },
    "Envoy": {
        "headers": {"server": r"envoy", "x-envoy-upstream-service-time": r"\d+"},
    },
    "KeyCDN": {
        "headers": {"server": r"keycdn", "x-edge-location": r".+"},
    },
    "StackPath": {
        "headers": {"x-sp-url": r".+", "x-sp-wl": r".+"},
    },
    "Sucuri": {
        "headers": {"x-sucuri-id": r".+", "server": r"Sucuri"},
    },
    "Imperva / Incapsula": {
        "headers": {"x-iinfo": r".+", "x-cdn": r"Imperva|Incapsula"},
        "cookies": [r"\bvisid_incap_\d+", r"\bincap_ses_\d+"],
    },

    # =========================================================================
    # PROGRAMMING LANGUAGES
    # =========================================================================
    "PHP": {
        "headers": {"x-powered-by": r"PHP", "server": r"\bPHP\b"},
        "cookies": [r"\bPHPSESSID\b"],
        "html": [r"""(?:src|href|action)=["'][^"']*\.php[\?"']"""],
    },
    "ASP.NET": {
        "headers": {"x-powered-by": r"ASP\.NET", "x-aspnet-version": r"\d"},
        "cookies": [r"\bASP\.NET_SessionId\b", r"\b__RequestVerificationToken\b"],
        "html": [r"__VIEWSTATE", r"__EVENTVALIDATION", r'id="aspnetForm"'],
    },
    "Java / Servlet": {
        "headers": {"x-powered-by": r"Servlet|JSP|JSF"},
        "cookies": [r"\bJSESSIONID\b"],
        "html": [
            r"""(?:src|href|action)=["'][^"']*\.jsp[\?"']""",
            r"""(?:src|href|action)=["'][^"']*\.jsf[\?"']""",
        ],
    },
    "Python": {
        "headers": {"x-powered-by": r"\bPython\b", "server": r"\bPython\b"},
    },
    "Ruby": {
        "headers": {"x-powered-by": r"Phusion Passenger|Ruby"},
        "html": [
            r'name="csrf-token"\s+content="[^"]*".*'
            r'name="csrf-param"\s+content="authenticity_token"'
        ],
    },
    "Node.js": {
        "headers": {"x-powered-by": r"Express"},
    },
    "Go": {
        "headers": {
            "x-powered-by": r"\b(?:Gin|Echo|Fiber)\b",
            "server": r"\b(?:Gin|Echo|Fiber)\b",
        },
    },
    "Perl": {
        "headers": {"server": r"\bPerl\b|Mason"},
    },
    "ColdFusion": {
        "headers": {"server": r"ColdFusion"},
        "cookies": [r"\bCFID\b", r"\bCFTOKEN\b"],
        "html": [r"""(?:src|href|action)=["'][^"']*\.cfm[\?"']"""],
    },
    "Erlang": {
        "headers": {"server": r"MochiWeb|Yaws|Cowboy"},
    },

    # =========================================================================
    # BACKEND FRAMEWORKS
    # =========================================================================
    "Django": {
        "cookies": [r"\bcsrftoken\b", r"\bdjango_language\b"],
        "html": [r'name="csrfmiddlewaretoken"'],
        "implies": ["Python"],
    },
    "Flask": {
        "headers": {"x-powered-by": r"\bFlask\b", "server": r"\bWerkzeug\b"},
        "implies": ["Python"],
    },
    "FastAPI": {
        "headers": {"x-powered-by": r"FastAPI", "server": r"uvicorn"},
        "implies": ["Python"],
    },
    "Ruby on Rails": {
        "headers": {"x-powered-by": r"Phusion Passenger", "x-runtime": r"^\d+\.\d+$"},
        "cookies": [r"\b_[a-z]+_session\b"],
        "html": [
            r'name="csrf-param"\s+content="authenticity_token"',
            r"data-turbolinks-track",
            r"action_controller",
        ],
        "implies": ["Ruby"],
    },
    "Laravel": {
        "cookies": [r"\blaravel_session\b"],
        "html": [r"""<input[^>]+name=["']_token["']""", r"/vendor/laravel"],
        "implies": ["PHP"],
    },
    "Symfony": {
        "headers": {"x-debug-token": r".+", "x-debug-token-link": r".+"},
        "html": [r"sf-toolbar", r"/_profiler/[a-f0-9]+"],
        "implies": ["PHP"],
    },
    "CakePHP": {
        "cookies": [r"\bcakephp\b"],
        "implies": ["PHP"],
    },
    "CodeIgniter": {
        "cookies": [r"\bci_session\b"],
        "headers": {"x-powered-by": r"CodeIgniter"},
        "implies": ["PHP"],
    },
    "Spring Boot": {
        "headers": {"x-application-context": r".+"},
        "html": [r"Whitelabel Error Page"],
        "implies": ["Java / Servlet"],
    },
    "Spring": {
        "cookies": [r"\bJSESSIONID\b"],
        "html": [r"org\.springframework", r"spring-security"],
        "implies": ["Java / Servlet"],
    },
    "Express.js": {
        "headers": {"x-powered-by": r"^Express$"},
        "implies": ["Node.js"],
    },
    "Koa": {
        "headers": {"x-powered-by": r"\bKoa\b"},
        "implies": ["Node.js"],
    },
    "Hapi": {
        "headers": {"x-powered-by": r"\bhapi\b"},
        "implies": ["Node.js"],
    },

    # =========================================================================
    # JS FRAMEWORKS / META-FRAMEWORKS
    # =========================================================================
    "Next.js": {
        "headers": {"x-nextjs-cache": r".+", "x-powered-by": r"Next\.js"},
        "cookies": [r"\b__next\b"],
        "html": [r"/_next/static/", r'"buildId"\s*:', r"__NEXT_DATA__"],
        "scriptSrc": [r"/_next/static/"],
        "js": [r"__NEXT_DATA__|__next_f", r"NextResponse|NextRequest"],
        "implies": ["React"],
    },
    "Nuxt.js": {
        "html": [r"window\.__NUXT__", r"/_nuxt/[a-zA-Z0-9]", r'id="__nuxt"'],
        "scriptSrc": [r"/_nuxt/"],
        "js": [r"__NUXT__|nuxtApp", r"useNuxtApp"],
        "implies": ["Vue.js"],
    },
    "React Router": {
        "html": [r"react-router", r"data-reactrouter"],
        "js": [
            r"\bUNSAFE_NavigationContext\b",
            r"\bcreateBrowserRouter\b",
            r"\bReact Router\b",
            r"react-router-dom",
            r"\bmatchRoutes\b",
            r"\bRouteErrorBoundary\b",
            r"\buseNavigate\b",
        ],
        "implies": ["React"],
    },
    "Apollo": {
        "html": [r"apollo-client", r"@apollo/client", r"apollographql\.com"],
        "js": [
            r"\bApolloClient\b",
            r"\bInMemoryCache\b",
            r"@apollo/client",
            r"apollo-link",
            r"\bApolloProvider\b",
            r"ApolloError",
            r"[\"\']\./[Aa]pollo[\w-]*\.js[\"']",
        ],
        "implies": ["GraphQL"],
    },
    "Redux": {
        "html": [r"redux\.min\.js"],
        "js": [
            r"\bcreateStore\b.*\bcombineReducers\b|\bcombineReducers\b.*\bcreateStore\b",
            r"@reduxjs/toolkit",
            r"\bconfigureStore\b.*\breducers\b",
            r"__REDUX_DEVTOOLS_EXTENSION__",
        ],
        "implies": ["React"],
    },
    "Emotion": {
        "html": [r"data-emotion"],
        "js": [r"@emotion/react", r"@emotion/styled", r"\bemotionCss\b"],
    },
    "styled-components": {
        "html": [r"data-styled", r"__sc-[a-zA-Z0-9]"],
        "js": [r"styled-components", r"__sc-[a-zA-Z0-9]"],
    },
    "TypeScript": {
        "js": [
            r"__decorate\s*\(\s*\[",
            r"__metadata\s*\(\s*[\"']design:",
            r"[\"']\./[\w./-]+\.tsx?[\"']",
        ],
    },
    "Gatsby": {
        "html": [
            r"gatsby-script-", r"gatsby-image",
            r"/gatsby-browser-entry\.js", r"gatsby-chunk-mapping",
        ],
        "js": [r"gatsby-browser-entry", r"gatsbyImageData"],
        "implies": ["React"],
    },
    "Svelte / SvelteKit": {
        "html": [r"__sveltekit/", r'class="[^"]*svelte-[a-z0-9]{5,}', r"__data\.json"],
        "js": [
            r"\bSvelteComponent\b",
            r"svelte/internal",
            r"create_fragment",
        ],
    },
    "Remix": {
        "html": [r"__remix_context", r"window\.__remixContext"],
        "js": [r"@remix-run/react", r"__remixContext"],
        "implies": ["React"],
    },
    "Astro": {
        "html": [r"/_astro/[a-zA-Z0-9]", r'class="astro-[A-Za-z0-9]'],
        "scriptSrc": [r"/_astro/"],
    },
    "Angular": {
        "html": [
            r'ng-version="[\d.]+"', r"\bng-app\b", r"\bng-controller\b",
            r"angular\.min\.js", r"<app-root\b",
        ],
        "scriptSrc": [r"angular(?:\.min)?\.js"],
        "js": [
            r"\u0275\u0275defineComponent",
            r"@angular/core",
            r"\bNgModule\b",
            r"platformBrowserDynamic",
        ],
    },
    "React": {
        "html": [
            r"react\.production\.min\.js", r"react-dom\.production",
            r"data-reactroot", r"\breact-app\b",
            r'id="__next"',
        ],
        "scriptSrc": [
            r"react(?:\.production)?(?:\.min)?\.js",
            r"react-dom",
        ],
        "js": [
            r"__SECRET_INTERNALS_DO_NOT_USE_OR_YOU_WILL_BE_FIRED",
            r"\breact\.production\b",
            r"\breactDOMServer\b",
            r"\bReactCurrentOwner\b",
            r"react-dom",
        ],
    },
    "Vue.js": {
        "html": [
            r"vue\.runtime\.min\.js", r"vue\.min\.js", r"vue\.global\.prod\.js",
            r"\bv-cloak\b", r"data-v-[a-f0-9]{6,}",
        ],
        "scriptSrc": [r"vue(?:\.global|\.runtime)?(?:\.prod)?(?:\.min)?\.js"],
        "js": [
            r"\b__VUE__\b",
            r"\b__VUE_HMR_RUNTIME__\b",
            r"createVNode|createElementVNode",
            r"Vue\.version\s*=",
        ],
    },
    "jQuery": {
        "html": [r"jquery[.\-/][\d]", r"jquery\.min\.js"],
        "scriptSrc": [r"jquery(?:\.min)?\.js"],
        "js": [r"\.fn\.jquery\s*=", r"jQuery\s+v?\d+\.\d+"],
    },
    "Ember.js": {
        "html": [r"ember\.js", r"ember-cli-", r"data-ember-action"],
    },
    "Backbone.js": {
        "html": [r"backbone\.js", r"backbone-min\.js"],
    },
    "Alpine.js": {
        "html": [
            r"cdn\.jsdelivr\.net/[^\"]*alpine",
            r"unpkg\.com/alpinejs",
            r"alpine\.min\.js",
        ],
    },
    "HTMX": {
        "html": [r"htmx\.org", r"htmx\.min\.js"],
    },
    "Turbo / Hotwire": {
        "html": [r"@hotwired/turbo", r"turbo\.es\d+-", r"turbolinks\.js"],
    },
    "Stimulus": {
        "html": [r"@hotwired/stimulus", r"stimulus\.min\.js", r'data-controller="'],
    },

    # =========================================================================
    # CSS FRAMEWORKS
    # =========================================================================
    "Bootstrap": {
        "html": [r"bootstrap\.min\.(css|js)", r"bootstrap[\./][\d]"],
    },
    "Tailwind CSS": {
        "html": [r"tailwindcss", r"tailwind\.min\.css"],
    },
    "Bulma": {
        "html": [r"bulma\.min\.css", r"bulma/[\d]"],
    },
    "Foundation": {
        "html": [r"foundation\.min\.css", r"foundation\.min\.js"],
    },
    "Materialize": {
        "html": [r"materialize\.min\.css", r"materialize\.min\.js"],
    },

    # =========================================================================
    # CMS
    # =========================================================================
    "WordPress": {
        "headers": {"x-powered-by": r"WordPress", "link": r"wp\.me|wp-json"},
        "html": [
            r"/wp-content/", r"/wp-includes/", r"wp-json",
            r'<meta name="generator" content="WordPress',
        ],
        "cookies": [r"\bwordpress_logged_in_", r"\bwp-settings-\d"],
        "implies": ["PHP"],
    },
    "Drupal": {
        "headers": {
            "x-generator": r"Drupal",
            "x-drupal-cache": r".+",
            "x-drupal-dynamic-cache": r".+",
        },
        "html": [
            r"Drupal\.settings", r"drupal\.js", r"/sites/default/files/",
            r'<meta name="generator" content="Drupal',
        ],
        "cookies": [r"\bDrupal\.visitor\b", r"\bSSESS[a-f0-9]{32}\b"],
        "implies": ["PHP"],
    },
    "Joomla": {
        "html": [
            r"/media/jui/", r"/components/com_[a-z]+",
            r'<meta name="generator" content="Joomla',
        ],
        "cookies": [r"\bjoomla_[a-z]"],
        "implies": ["PHP"],
    },
    "Magento": {
        "html": [
            r"Mage\.Cookies", r"/skin/frontend/", r"mage/cookies\.js",
            r'<script type="text/x-magento-init"',
            r"/static/version\d+/frontend/",
        ],
        "cookies": [r"\bform_key\b"],
        "implies": ["PHP"],
    },
    "Shopify": {
        "headers": {"x-shopify-stage": r".+", "x-shopid": r"\d+"},
        "html": [r"cdn\.shopify\.com/s/", r"Shopify\.theme", r"myshopify\.com"],
        "cookies": [r"\b_shopify_s\b", r"\b_shopify_y\b"],
    },
    "Squarespace": {
        "html": [
            r"static\.squarespace\.com", r"squarespace-cdn\.com", r"sqs-site-css",
        ],
    },
    "Wix": {
        "html": [
            r"static\.wixstatic\.com", r"static\.parastorage\.com", r"wix-code-sdk",
        ],
    },
    "Ghost": {
        "headers": {"x-powered-by": r"Ghost"},
        "html": [
            r'<meta name="generator" content="Ghost',
            r"/ghost/api/", r"ghost\.org/changelog",
        ],
        "meta": r"Ghost",
    },
    "Hugo": {
        "html": [r'<meta name="generator" content="Hugo'],
        "meta": r"Hugo",
    },
    "Jekyll": {
        "html": [r'<meta name="generator" content="Jekyll'],
        "meta": r"Jekyll",
    },
    "Hexo": {
        "html": [r'<meta name="generator" content="Hexo'],
        "meta": r"Hexo",
    },
    "Pelican": {
        "html": [r'<meta name="generator" content="Pelican'],
        "meta": r"Pelican",
    },
    "Webflow": {
        "html": [r'data-wf-site="', r'data-wf-page="', r"webflow\.js"],
    },
    "Contentful": {
        "html": [r"cdn\.contentful\.com/", r"images\.ctfassets\.net/"],
    },
    "Strapi": {
        "headers": {"x-powered-by": r"Strapi"},
    },
    "Craft CMS": {
        "headers": {"x-powered-by": r"Craft CMS"},
        "cookies": [r"\bCraftSessionId\b"],
        "html": [r"craftcms\.com"],
        "implies": ["PHP"],
    },
    "TYPO3": {
        "html": [
            r'<meta name="generator" content="TYPO3',
            r"/typo3conf/", r"/typo3temp/",
        ],
        "cookies": [r"\bfe_typo_user\b"],
        "implies": ["PHP"],
    },
    "Adobe Experience Manager": {
        "html": [
            r"/etc\.clientlibs/", r"/content/dam/[a-z]",
            r'<div class="[^"]*cq-', r"/etc/designs/[a-z]",
        ],
    },
    "Sitecore": {
        "cookies": [r"\bSC_ANALYTICS_GLOBAL_COOKIE\b"],
        "html": [r"/sitecore/shell", r"sitecore-placeholder", r'<img[^>]+/-/media/'],
    },
    "Kentico": {
        "html": [r"/CMSPages/", r"/getmedia/[a-f0-9-]+"],
        "cookies": [r"\bCMSPreferredCulture\b"],
    },
    "Umbraco": {
        "html": [r"/umbraco/", r"umbraco-forms"],
        "cookies": [r"\bUMB_UCONTEXT\b"],
        "implies": ["ASP.NET"],
    },
    "HubSpot CMS": {
        "html": [r"js\.hs-scripts\.com/\d+", r"js\.hsforms\.net/", r"hs-banner-"],
        "headers": {"x-hs-hub-id": r"\d+"},
    },
    "DNN / DotNetNuke": {
        "html": [r"/DesktopModules/", r'dnn_ctr\d+'],
        "cookies": [r"\b\.DOTNETNUKE\b", r"\bdnn_IsMobile\b"],
        "implies": ["ASP.NET"],
    },
    "Sitefinity": {
        "html": [r"/Sitefinity/", r"Telerik\.Sitefinity"],
        "implies": ["ASP.NET"],
    },

    # =========================================================================
    # E-COMMERCE
    # =========================================================================
    "WooCommerce": {
        "html": [r"/wp-content/plugins/woocommerce/", r"wc-ajax=", r"woocommerce-"],
        "implies": ["WordPress"],
    },
    "PrestaShop": {
        "html": [r"/modules/prestashop", r"/themes/classic/assets/"],
        "cookies": [r"\bPrestaShop-[a-f0-9]+\b"],
    },
    "OpenCart": {
        "html": [r"catalog/view/theme/", r"route=common/home", r"route=product/"],
        "cookies": [r"\bOCSESSID\b"],
    },
    "BigCommerce": {
        "html": [r"cdn\d+\.bigcommerce\.com", r"stencil-utils"],
        "headers": {"x-bc-store-version": r".+"},
    },
    "Salesforce Commerce Cloud": {
        "html": [r"/on/demandware\.store/", r"demandware\.edgekey\.net"],
        "cookies": [r"\bdwsid\b"],
    },

    # =========================================================================
    # ANALYTICS & MARKETING
    # =========================================================================
    "Google Analytics": {
        "html": [
            r"google-analytics\.com/analytics\.js",
            r"www\.google-analytics\.com/ga\.js",
            r"www\.googletagmanager\.com/gtag/",
            r"\bGoogleAnalyticsObject\b",
        ],
    },
    "Google Tag Manager": {
        "html": [
            r"googletagmanager\.com/gtm\.js\?id=GTM-",
            r"googletagmanager\.com/ns\.html\?id=GTM-",
        ],
    },
    "Google Analytics 4": {
        "html": [r"""gtag\(\s*["']config["'],\s*["']G-[A-Z0-9]+["']"""],
    },
    "Facebook Pixel": {
        "html": [
            r"connect\.facebook\.net/[a-z_]+/fbevents\.js",
            r"""\bfbq\(\s*['"]init['"]""",
        ],
    },
    "Hotjar": {
        "html": [r"static\.hotjar\.com/c/hotjar-", r"""\bhj\(\s*['"]identify['"]"""],
    },
    "Segment": {
        "html": [r"cdn\.segment\.com/analytics\.js/", r"cdn\.segment\.io/"],
    },
    "Mixpanel": {
        "html": [r"cdn\.mxpnl\.com/", r"mixpanel\.com/track"],
    },
    "Heap": {
        "html": [r"heapanalytics\.com/js/heap-\d+", r"cdn\.heapanalytics\.com"],
    },
    "Matomo / Piwik": {
        "html": [r"matomo\.js", r"piwik\.js", r"matomo\.php\?"],
    },
    "Plausible": {
        "html": [r"plausible\.io/js/"],
    },
    "Amplitude": {
        "html": [r"cdn\.amplitude\.com/", r"amplitude\.getInstance"],
    },
    "PostHog": {
        "html": [r"posthog\.com/static/array\.js", r"us\.posthog\.com"],
    },
    "Clarity": {
        "html": [r"clarity\.ms/tag/", r"www\.clarity\.ms/"],
    },

    # =========================================================================
    # SECURITY / WAF / CAPTCHA
    # =========================================================================
    "Wordfence": {
        "html": [r"wordfence\.com", r"\bwfLz="],
    },
    "AWS WAF": {
        "headers": {"x-amzn-waf-action": r".+"},
        "cookies": [r"\baws-waf-token\b"],
    },
    "Cloudflare WAF": {
        "headers": {"cf-chl-bypass": r".+"},
        "html": [r"challenges\.cloudflare\.com/cdn-cgi/challenge-platform/"],
    },
    "ModSecurity": {
        "headers": {"server": r"mod_security|ModSecurity"},
    },
    "reCAPTCHA": {
        "html": [
            r"www\.google\.com/recaptcha/api",
            r'class="g-recaptcha"',
            r"grecaptcha\.execute",
        ],
    },
    "hCaptcha": {
        "html": [r"js\.hcaptcha\.com/1/api\.js", r'class="h-captcha"'],
    },
    "Turnstile": {
        "html": [r"challenges\.cloudflare\.com/turnstile/"],
    },
    "Akamai Bot Manager": {
        "cookies": [r"\bak_bmsc\b", r"\bbm_sz\b"],
    },
    "PerimeterX": {
        "cookies": [r"\b_pxhd\b", r"\b_pxvid\b"],
        "html": [r"client\.perimeterx\.net/"],
    },
    "DataDome": {
        "cookies": [r"\bdatadome\b"],
        "html": [r"js\.datadome\.co/"],
    },
    "Kasada": {
        "cookies": [r"\b_cd\b"],
        "headers": {"x-kpsdk-ct": r".+"},
    },

    # =========================================================================
    # HOSTING / PAAS
    # =========================================================================
    "Heroku": {
        "headers": {"via": r"\d+\.\d+\s+vegur"},
    },
    "Vercel": {
        "headers": {"x-vercel-id": r"[a-z]{3}\d?::", "server": r"Vercel"},
    },
    "Netlify": {
        "headers": {"x-nf-request-id": r"[a-f0-9-]+", "server": r"Netlify"},
    },
    "GitHub Pages": {
        "html": [r'<meta[^>]+name="hostname"[^>]+content="[^"]*github\.io"'],
    },
    "Firebase Hosting": {
        "headers": {"x-powered-by": r"Express", "server": r"Google Frontend"},
        "html": [r"firebaseapp\.com/__/", r"\.web\.app"],
    },
    "Render": {
        "headers": {"x-render-origin-server": r".+"},
    },
    "Fly.io": {
        "headers": {"fly-request-id": r".+", "server": r"Fly/"},
    },
    "Railway": {
        "headers": {"x-railway-fallback": r".+"},
    },
    "DigitalOcean App Platform": {
        "headers": {"x-do-app-origin": r".+", "x-do-orig-status": r".+"},
    },
    "Pantheon": {
        "headers": {"x-pantheon-styx-hostname": r".+"},
        "cookies": [r"\bSESSID\b"],
    },
    "WP Engine": {
        "headers": {"x-powered-by": r"WP Engine", "wpe-backend": r".+"},
    },
    "Kinsta": {
        "headers": {"x-kinsta-cache": r".+"},
    },
    "Pagely": {
        "headers": {
            "x-powered-by": r"Starter|Developer|Professional|Business|Enterprise",
        },
    },

    # =========================================================================
    # CLOUD STORAGE
    # =========================================================================
    "Amazon S3": {
        "headers": {"server": r"AmazonS3", "x-amz-bucket-region": r".+"},
        "html": [
            r"s3\.amazonaws\.com/[a-z0-9]",
            r"s3-[a-z0-9-]+\.amazonaws\.com/[a-z0-9]",
        ],
    },
    "Google Cloud Storage": {
        "html": [r"storage\.googleapis\.com/[a-z0-9]"],
    },
    "Azure Blob Storage": {
        "html": [r"[a-z0-9]+\.blob\.core\.windows\.net/"],
    },

    # =========================================================================
    # CDN (FRONTEND ASSETS)
    # =========================================================================
    "jsDelivr": {
        "html": [r"cdn\.jsdelivr\.net/"],
    },
    "cdnjs": {
        "html": [r"cdnjs\.cloudflare\.com/ajax/libs/"],
    },
    "unpkg": {
        "html": [r"unpkg\.com/[a-z@]"],
    },
    "Cloudinary": {
        "html": [r"res\.cloudinary\.com/[a-z0-9]"],
    },
    "Imgix": {
        "html": [r"[a-z0-9]+\.imgix\.net/"],
    },

    # =========================================================================
    # JS BUILD TOOLS & BUNDLERS
    # =========================================================================
    "Webpack": {
        "html": [r"\bwebpackJsonp\b", r"\b__webpack_require__\b", r"\bwebpackChunk[A-Z_]"],
        "js": [r"\b__webpack_require__\b", r"\bwebpackChunk\b"],
    },
    "Vite": {
        "html": [
            r"/@vite/client",
            r'<script[^>]+type="module"[^>]+/assets/index-[a-zA-Z0-9]+\.js',
            r'<link[^>]+/assets/index-[a-zA-Z0-9]+\.css[^>]+crossorigin',
        ],
        "scriptSrc": [r"/@vite/client"],
        "js": [r"/@vite/client", r"\bVITE_"],
    },
    "Parcel": {
        "html": [r"/parcel-[a-f0-9]+\.js"],
    },

    # =========================================================================
    # JS LIBRARIES
    # =========================================================================
    "Lodash": {
        "html": [r"lodash\.min\.js", r"lodash\.core\.min\.js"],
        "scriptSrc": [r"lodash(?:\.min)?\.js"],
        "js": [r"lodash\.VERSION\s*=", r"\b_\.VERSION\b.*lodash"],
    },
    "Moment.js": {
        "html": [r"moment\.min\.js", r"moment-with-locales\.min\.js"],
    },
    "Axios": {
        "html": [r"axios\.min\.js", r"cdn\.jsdelivr\.net/npm/axios"],
    },
    "D3.js": {
        "html": [r"d3\.min\.js", r"d3js\.org/d3\."],
    },
    "Three.js": {
        "html": [r"three\.min\.js", r"three\.module\.js"],
    },
    "Chart.js": {
        "html": [r"chart\.min\.js", r"cdn\.jsdelivr\.net/npm/chart\.js"],
    },
    "Socket.IO": {
        "html": [r"socket\.io\.min\.js", r"/socket\.io/socket\.io\.js"],
    },

    # =========================================================================
    # FONTS & ICONS
    # =========================================================================
    "Font Awesome": {
        "html": [
            r"font-awesome/[\d.]", r"fontawesome-free/",
            r"use\.fontawesome\.com/", r"kit\.fontawesome\.com/",
        ],
    },
    "Google Fonts": {
        "html": [r"fonts\.googleapis\.com/css", r"fonts\.gstatic\.com/s/"],
    },
    "Adobe Fonts / Typekit": {
        "html": [r"use\.typekit\.net/[a-z0-9]+\.css"],
    },
    "Material Icons": {
        "html": [r"fonts\.googleapis\.com/icon\?family=Material"],
    },

    # =========================================================================
    # PAYMENTS
    # =========================================================================
    "Stripe": {
        "html": [r"js\.stripe\.com/v\d", r"Stripe\(['\"]pk_"],
    },
    "PayPal": {
        "html": [r"paypal\.com/sdk/js", r"paypalobjects\.com/api/"],
    },
    "Braintree": {
        "html": [r"js\.braintreegateway\.com/"],
    },
    "Square": {
        "html": [r"js\.squareup\.com/", r"squarecdn\.com/js/"],
    },
    "Adyen": {
        "html": [r"checkoutshopper-live\.adyen\.com/"],
    },

    # =========================================================================
    # CHAT / SUPPORT
    # =========================================================================
    "Intercom": {
        "html": [r"widget\.intercom\.io/widget/", r"js\.intercomcdn\.com/"],
    },
    "Zendesk": {
        "html": [r"static\.zdassets\.com/ekr/", r"zopim\.com/\?"],
    },
    "Drift": {
        "html": [r"js\.driftt\.com/include/\d+/"],
    },
    "Crisp": {
        "html": [r"client\.crisp\.chat/l\.js"],
    },
    "LiveChat": {
        "html": [r"cdn\.livechatinc\.com/tracking\.js"],
    },
    "Tawk.to": {
        "html": [r"embed\.tawk\.to/[a-f0-9]+/"],
    },
    "Freshdesk": {
        "html": [r"wchat\.freshchat\.com/"],
    },
    "Olark": {
        "html": [r"static\.olark\.com/jsclient/"],
    },
    "HubSpot Chat": {
        "html": [r"js\.usemessages\.com/conversations-embed"],
    },

    # =========================================================================
    # MONITORING & ERROR TRACKING
    # =========================================================================
    "Sentry": {
        "html": [r"browser\.sentry-cdn\.com/[\d.]+/bundle", r"Sentry\.init\("],
        "scriptSrc": [r"sentry-cdn\.com/", r"@sentry/browser"],
        "js": [r"\bSentry\.init\b", r"@sentry/browser", r"sentryWrapped"],
    },
    "Datadog RUM": {
        "html": [r"www\.datadoghq-browser-agent\.com/", r"dd-rum-synth"],
    },
    "New Relic": {
        "html": [r"js-agent\.newrelic\.com/", r"\bNREUM\b"],
    },
    "Bugsnag": {
        "html": [r"d2wy8f7a9ursnm\.cloudfront\.net/.*bugsnag"],
    },
    "LogRocket": {
        "html": [r"cdn\.logrocket\.io/LogRocket"],
    },
    "FullStory": {
        "html": [r"fullstory\.com/s/fs\.js"],
    },
    "Dynatrace": {
        "html": [r"js-cdn\.dynatrace\.com/jstag/"],
    },

    # =========================================================================
    # A/B TESTING & FEATURE FLAGS
    # =========================================================================
    "Optimizely": {
        "html": [r"cdn\.optimizely\.com/js/\d+"],
    },
    "LaunchDarkly": {
        "html": [r"app\.launchdarkly\.com/sdk/", r"sdk\.launchdarkly\.com/"],
    },
    "VWO": {
        "html": [r"dev\.visualwebsiteoptimizer\.com/"],
    },

    # =========================================================================
    # TAG MANAGERS
    # =========================================================================
    "Tealium": {
        "html": [r"tags\.tiqcdn\.com/utag/"],
    },
    "Adobe Launch / DTM": {
        "html": [r"assets\.adobedtm\.com/"],
    },

    # =========================================================================
    # AUTHENTICATION
    # =========================================================================
    "Auth0": {
        "html": [r"cdn\.auth0\.com/js/", r"\.auth0\.com/authorize"],
        "cookies": [r"\bauth0\b"],
    },
    "Okta": {
        "html": [r"\.okta\.com/oauth2/", r"okta-sign-in"],
        "cookies": [r"\bokta-oauth-nonce\b"],
    },
    "Firebase Auth": {
        "html": [r"firebase\.auth\(\)", r"firebaseauth\.googleapis\.com/"],
    },
    "Keycloak": {
        "html": [r"/auth/realms/", r"keycloak\.js"],
    },

    # =========================================================================
    # MISCELLANEOUS
    # =========================================================================
    "GraphQL": {
        "html": [
            r"""["'](?:https?://[^"']*)?/graphql["']""",
            r"graphiql\.min\.js", r"GraphQL Playground",
        ],
        "js": [
            r"\b__typename\b",
            r"\bGraphQLSchema\b",
            r"/graphql",
            r"graphql-tag",
            r"\bgql\s*`",
        ],
    },
    "Swagger UI": {
        "html": [r"swagger-ui\.css", r"swagger-ui-bundle\.js"],
    },
    "Redoc": {
        "html": [r"redoc\.standalone\.js", r"<redoc\b"],
    },
    "Service Worker": {
        "html": [r"navigator\.serviceWorker\.register\("],
    },
    "PWA": {
        "html": [r"""<link[^>]+rel=["']manifest["'][^>]+\.(?:json|webmanifest)["']"""],
    },
    "AMP": {
        "html": [r"<html[^>]+\u26a1", r"cdn\.ampproject\.org/v\d"],
    },
    "Microsoft SharePoint": {
        "headers": {"microsoftsharepointteamservices": r"[\d.]+", "sprequestguid": r".+"},
        "html": [r"/_layouts/\d+/", r"SPClientTemplates"],
    },
    "Salesforce": {
        "html": [r"\.force\.com/", r"\.salesforce\.com/", r"\.visualforce\.com/"],
        "headers": {"x-sfdc-server": r".+"},
    },
    "Gravatar": {
        "html": [r"gravatar\.com/avatar/[a-f0-9]"],
    },
    "Disqus": {
        "html": [r"disqus\.com/embed\.js", r'id="disqus_thread"'],
    },
    "Google Maps": {
        "html": [r"maps\.googleapis\.com/maps/api/js"],
    },
    "YouTube Embed": {
        "html": [r"youtube\.com/embed/", r"youtube-nocookie\.com/embed/"],
    },
    "Vimeo Embed": {
        "html": [r"player\.vimeo\.com/video/"],
    },
    "Cookiebot": {
        "html": [r"consent\.cookiebot\.com/"],
    },
    "OneTrust": {
        "html": [r"cdn\.cookielaw\.org/consent/", r"optanon\.blob\.core"],
    },
    "CookieYes": {
        "html": [r"cdn-cookieyes\.com/client_data/"],
    },
    "Recaptcha Enterprise": {
        "html": [r"recaptcha/enterprise\.js"],
    },
}

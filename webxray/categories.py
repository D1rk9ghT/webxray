"""Technology-to-category mapping and categorization logic."""
from __future__ import annotations

from collections import defaultdict

CATEGORIES: dict[str, list[str]] = {
    "Web Server": [
        "Nginx", "Apache", "Apache Tomcat", "IIS", "LiteSpeed", "Caddy",
        "OpenResty", "Traefik", "HAProxy", "Kestrel", "Gunicorn", "Uvicorn",
        "Cowboy",
    ],
    "CDN / Proxy": [
        "Cloudflare", "Amazon CloudFront", "Fastly", "Akamai", "Varnish",
        "Envoy", "KeyCDN", "StackPath", "Sucuri", "Imperva / Incapsula",
        "jsDelivr", "cdnjs", "unpkg", "Cloudinary", "Imgix",
    ],
    "Language": [
        "PHP", "ASP.NET", "Java / Servlet", "Python", "Ruby", "Node.js",
        "Go", "Perl", "ColdFusion", "Erlang", "TypeScript",
    ],
    "Backend Framework": [
        "Django", "Flask", "FastAPI", "Ruby on Rails", "Laravel", "Symfony",
        "CakePHP", "CodeIgniter", "Spring Boot", "Spring", "Express.js",
        "Koa", "Hapi",
    ],
    "JS Framework": [
        "Next.js", "Nuxt.js", "Gatsby", "Svelte / SvelteKit", "Remix",
        "Astro", "Angular", "React", "React Router", "Vue.js", "jQuery",
        "Ember.js", "Backbone.js", "Alpine.js", "HTMX", "Turbo / Hotwire",
        "Stimulus",
    ],
    "CSS Framework": [
        "Bootstrap", "Tailwind CSS", "Bulma", "Foundation", "Materialize",
    ],
    "CMS": [
        "WordPress", "Drupal", "Joomla", "Ghost", "Hugo", "Jekyll", "Hexo",
        "Pelican", "Webflow", "Contentful", "Strapi", "Craft CMS", "TYPO3",
        "Adobe Experience Manager", "Sitecore", "Kentico", "Umbraco",
        "HubSpot CMS", "DNN / DotNetNuke", "Sitefinity", "Squarespace", "Wix",
    ],
    "E-Commerce": [
        "Shopify", "Magento", "WooCommerce", "PrestaShop", "OpenCart",
        "BigCommerce", "Salesforce Commerce Cloud",
    ],
    "Analytics": [
        "Google Analytics", "Google Tag Manager", "Google Analytics 4",
        "Facebook Pixel", "Hotjar", "Segment", "Mixpanel", "Heap",
        "Matomo / Piwik", "Plausible", "Amplitude", "PostHog", "Clarity",
    ],
    "Security / WAF": [
        "Wordfence", "AWS WAF", "Cloudflare WAF", "ModSecurity",
        "Akamai Bot Manager", "PerimeterX", "DataDome", "Kasada",
        "reCAPTCHA", "hCaptcha", "Turnstile", "Recaptcha Enterprise",
    ],
    "Hosting / PaaS": [
        "Heroku", "Vercel", "Netlify", "GitHub Pages", "Firebase Hosting",
        "Render", "Fly.io", "Railway", "DigitalOcean App Platform",
        "Pantheon", "WP Engine", "Kinsta", "Pagely",
    ],
    "Cloud Storage": [
        "Amazon S3", "Google Cloud Storage", "Azure Blob Storage",
    ],
    "Payments": [
        "Stripe", "PayPal", "Braintree", "Square", "Adyen",
    ],
    "Chat / Support": [
        "Intercom", "Zendesk", "Drift", "Crisp", "LiveChat", "Tawk.to",
        "Freshdesk", "Olark", "HubSpot Chat",
    ],
    "Monitoring": [
        "Sentry", "Datadog RUM", "New Relic", "Bugsnag", "LogRocket",
        "FullStory", "Dynatrace",
    ],
    "A/B Testing": [
        "Optimizely", "LaunchDarkly", "VWO",
    ],
    "Tag Manager": [
        "Tealium", "Adobe Launch / DTM",
    ],
    "Authentication": [
        "Auth0", "Okta", "Firebase Auth", "Keycloak",
    ],
    "Build Tool": [
        "Webpack", "Vite", "Parcel",
    ],
    "JS Library": [
        "Lodash", "Moment.js", "Axios", "D3.js", "Three.js", "Chart.js",
        "Socket.IO", "Apollo", "Redux", "Emotion", "styled-components",
    ],
    "Fonts & Icons": [
        "Font Awesome", "Google Fonts", "Adobe Fonts / Typekit", "Material Icons",
    ],
    "Privacy / Consent": [
        "Cookiebot", "OneTrust", "CookieYes",
    ],
    "Enterprise": [
        "Microsoft SharePoint", "Salesforce",
    ],
    "Media": [
        "YouTube Embed", "Vimeo Embed",
    ],
    "Other": [
        "GraphQL", "Swagger UI", "Redoc", "Service Worker", "PWA", "AMP",
        "Gravatar", "Disqus", "Google Maps",
    ],
}


def categorize(detected: dict) -> dict:
    """Map detected technologies into their categories."""
    categorized: dict[str, list[str]] = defaultdict(list)
    placed: set[str] = set()

    for cat, members in CATEGORIES.items():
        for tech in members:
            if tech in detected:
                categorized[cat].append(tech)
                placed.add(tech)

    for tech in detected:
        if tech not in placed:
            categorized["Other"].append(tech)

    return dict(categorized)

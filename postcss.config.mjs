/**
 * PostCSS configuration.
 *
 * Registers the Tailwind CSS v4 PostCSS plugin (@tailwindcss/postcss), which
 * is what compiles the `@import "tailwindcss"` statement in app/globals.css
 * into the utility classes the app uses.
 */

/** The PostCSS configuration, listing the plugins applied to the CSS. */
const config = {
  plugins: {
    "@tailwindcss/postcss": {},
  },
};

export default config;

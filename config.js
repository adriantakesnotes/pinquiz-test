// =====================================================================
//  YOUR SITE SETTINGS  —  this is the only file you need to edit.
// =====================================================================
//
//  1. Replace the text between the quotes on the two lines below with
//     the two values from your Supabase project
//     (Supabase → Project Settings → API Keys / Data API).
//  2. Keep the quote marks around each value.
//
//  While these still say PASTE_..., the site runs in DEMO MODE:
//  everything works, but games are only saved in your own browser.
// =====================================================================

window.QUIZ_CONFIG = {
  SUPABASE_URL: 'https://jvfevwhjphkfaxlfmehc.supabase.co',        // looks like https://abcdefgh.supabase.co
  SUPABASE_KEY: 'sb_publishable_9f_9_Z4hSJPCuxPfD2AAMg_tx3NOTRC',    // starts with sb_publishable_  (or the older "anon" key)

  SITE_NAME: "Hikari's PinQuiz (test)",                      // the name shown at the top of your site

  GOOGLE_SIGN_IN: true,
  PICTURES_URL: 'https://pinquiz-test-pictures.adriantakesnotes.workers.dev/',
  TEST_SITE: true,                                 // change to true AFTER you set up Google sign-in (see the guide)
};

<?php
// Loaded by Composer: adds Google to pooch_signin's sign-in page
PoochSignin\Methods::register(new PoochSignin\Method('google', 'Google', '/google/start', 'google/_button'));

<?php
//Copy to controllers/google_controller.php. It answers /google/start and /google/callback.
class GoogleController extends ApplicationController{
	use PoochSigninGoogle\GoogleActions;
}

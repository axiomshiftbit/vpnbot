<?php

/** Current session shape for unit tests that exercise cookie validation directly. */
function panelFixtureSession(Panel $panel, int $expires, int $actor, array $roster = [111, 222]): string
{
    $nonce = bin2hex(random_bytes(16));
    $version = AdminAccess::version(['admin'=>$roster], $actor);
    $mac = (new ReflectionMethod(Panel::class, 'sign'))->invoke($panel, $expires, $actor, $nonce, $version);
    return "$expires.$actor.$nonce.$mac";
}

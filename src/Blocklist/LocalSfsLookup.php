<?php

/*
 * This file is part of fof/anti-spam.
 *
 * Copyright (c) FriendsOfFlarum.
 *
 * For the full copyright and license information, please view the LICENSE.md
 * file that was distributed with this source code.
 */

namespace FoF\AntiSpam\Blocklist;

use FoF\AntiSpam\Api\SfsLookupInterface;
use FoF\AntiSpam\Api\SfsResponse;
use Symfony\Component\HttpFoundation\IpUtils;

class LocalSfsLookup implements SfsLookupInterface
{
    public function __construct(private BlocklistStore $store)
    {
    }

    public function check(?string $ip, ?string $email, ?string $username): SfsResponse
    {
        $lists = $this->store->read();

        if ($lists === null) {
            return new SfsResponse(['success' => false]);
        }

        $data = ['success' => true];

        if ($ip && IpUtils::checkIp($ip, $lists['networks'])) {
            $data['ip'] = ['blacklisted' => true];
        }

        if ($email && ($at = strrpos($email, '@')) !== false) {
            $domain = mb_strtolower(substr($email, $at + 1));

            if (in_array($domain, $lists['domains'], true) || $this->containsAny($domain, $lists['partialDomains'])) {
                $data['email'] = ['blacklisted' => true];
            }
        }

        if ($username && $this->containsAny(mb_strtolower($username), $lists['usernames'])) {
            $data['username'] = ['blacklisted' => true];
        }

        return new SfsResponse($data);
    }

    /** @param list<string> $patterns */
    private function containsAny(string $value, array $patterns): bool
    {
        foreach ($patterns as $pattern) {
            if (str_contains($value, $pattern)) {
                return true;
            }
        }

        return false;
    }
}

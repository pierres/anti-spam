<?php

/*
 * This file is part of fof/anti-spam.
 *
 * Copyright (c) FriendsOfFlarum.
 *
 * For the full copyright and license information, please view the LICENSE.md
 * file that was distributed with this source code.
 */

namespace FoF\AntiSpam\Console;

use Flarum\Console\AbstractCommand;
use Flarum\Settings\SettingsRepositoryInterface;
use FoF\AntiSpam\Blocklist\BlocklistStore;
use FoF\AntiSpam\SfsMode;
use GuzzleHttp\Client;
use GuzzleHttp\Psr7\Utils;
use Illuminate\Support\Str;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\IpUtils;
use UnexpectedValueException;

class UpdateBlocklistsCommand extends AbstractCommand
{
    private const MAX_BYTES = 8 * 1024 * 1024;

    public function __construct(
        private SettingsRepositoryInterface $settings,
        private BlocklistStore $store,
        private Client $http,
        private LoggerInterface $log
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->setName('fof:anti-spam:update-blocklists')
            ->setDescription('Refresh the local StopForumSpam blocklists in offline mode.');
    }

    protected function fire(): int
    {
        if (SfsMode::current($this->settings) !== SfsMode::Offline) {
            $this->info('Offline mode is disabled. No blocklists downloaded.');

            return self::SUCCESS;
        }

        try {
            $this->store->replace([
                'networks' => $this->download('toxic_ip_cidr'),
                'domains' => $this->download('toxic_domains_whole_filtered_10000'),
                'partialDomains' => $this->download('toxic_domains_partial'),
                'usernames' => $this->download('toxic_usernames_partial'),
            ]);
        } catch (\Exception $e) {
            $this->log->warning('[FoF Anti Spam] Blocklist update failed: '.$e->getMessage());
            $this->error($e->getMessage());

            return self::FAILURE;
        }

        $this->info('StopForumSpam blocklists updated.');

        return self::SUCCESS;
    }

    /** @return list<string> */
    private function download(string $name): array
    {
        $response = $this->http->get("https://www.stopforumspam.com/downloads/$name.txt", [
            'allow_redirects' => false,
            'connect_timeout' => 5,
            'timeout' => 30,
            'progress' => static function (float $total, float $received): void {
                if (max($total, $received) > self::MAX_BYTES) {
                    throw new UnexpectedValueException('Blocklist exceeds 8 MiB.');
                }
            },
        ]);

        if ($response->getStatusCode() !== 200 || ! Str::startsWith($response->getHeaderLine('Content-Type'), 'text/plain')) {
            throw new UnexpectedValueException("Unexpected response for $name.");
        }

        // The transfer size can be much smaller than the decoded body.
        $body = Utils::copyToString($response->getBody(), self::MAX_BYTES + 1);
        if (strlen($body) > self::MAX_BYTES) {
            throw new UnexpectedValueException('Blocklist exceeds 8 MiB.');
        }

        // Bound the number of array entries before splitting and compiling the list.
        $maxLines = $name === 'toxic_domains_whole_filtered_10000' ? 200_000 : 20_000;
        $body = rtrim($body, "\r\n");
        if (substr_count($body, "\n") >= $maxLines) {
            throw new UnexpectedValueException("Too many lines in $name.");
        }

        if (! mb_check_encoding($body, 'UTF-8')) {
            throw new UnexpectedValueException("Invalid encoding in $name.");
        }

        $entries = [];
        foreach (explode("\n", $body) as $line) {
            $entry = Str::lower(trim($line));

            if ($entry === '' || Str::startsWith($entry, '#')) {
                continue;
            }

            $valid = match ($name) {
                'toxic_ip_cidr' => $this->validNetwork($entry),
                'toxic_domains_whole_filtered_10000' => Str::contains($entry, '.') && preg_match('/^[a-z0-9.+-]+$/D', $entry),
                'toxic_domains_partial' => preg_match('/^[a-z0-9.-]{3,}$/D', $entry),
                'toxic_usernames_partial' => Str::length($entry) >= 3 && ! preg_match('/[<>[:cntrl:]]/', $entry),
                default => false,
            };

            if (! $valid) {
                throw new UnexpectedValueException("Invalid entry in $name.");
            }

            $entries[] = $entry;
        }

        $entries = array_values(array_unique($entries));
        if (count($entries) < 10) {
            throw new UnexpectedValueException("Too few entries in $name.");
        }

        return $entries;
    }

    private function validNetwork(string $entry): bool
    {
        [$ip, $prefix] = array_pad(explode('/', $entry, 2), 2, '');

        return filter_var($ip, FILTER_VALIDATE_IP) && ctype_digit($prefix) && (int) $prefix > 0 && IpUtils::checkIp($ip, $entry);
    }
}

<?php

/*
 * This file is part of fof/anti-spam.
 *
 * Copyright (c) FriendsOfFlarum.
 *
 * For the full copyright and license information, please view the LICENSE.md
 * file that was distributed with this source code.
 */

namespace FoF\AntiSpam\Tests\integration;

use Flarum\Testing\integration\ConsoleTestCase;
use FoF\AntiSpam\Blocklist\BlocklistStore;
use FoF\AntiSpam\Blocklist\LocalSfsLookup;
use FoF\AntiSpam\SfsMode;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\Psr7\Response;
use Illuminate\Console\Scheduling\Schedule;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;

class UpdateBlocklistsTest extends ConsoleTestCase
{
    private const COMMAND = 'fof:anti-spam:update-blocklists';

    protected function setUp(): void
    {
        parent::setUp();

        $this->extension('fof-anti-spam');
    }

    private function fakeDownloads(Response ...$responses): MockHandler
    {
        $handler = new MockHandler($responses);
        $this->app()->getContainer()->instance(Client::class, new Client(['handler' => $handler]));

        return $handler;
    }

    #[Test]
    public function no_downloads_in_online_mode()
    {
        $this->fakeDownloads();

        $this->assertStringContainsString('No blocklists downloaded', $this->runCommand(['command' => self::COMMAND]));
    }

    #[Test]
    #[TestWith(['https://example.test', '51 11 * * *'])]
    #[TestWith(['https://other.example.test', '56 20 * * *'])]
    public function the_daily_update_has_a_stable_time_per_forum_and_cannot_overlap(string $url, string $expression)
    {
        $this->config('url', $url);

        $schedule = $this->app()->getContainer()->make(Schedule::class);
        $event = collect($schedule->events())->sole(fn ($event) => str_contains((string) $event->command, self::COMMAND));

        $this->assertSame($expression, $event->expression);
        $this->assertTrue($event->withoutOverlapping);
    }

    private function list(string $entry): Response
    {
        return new Response(200, ['Content-Type' => 'text/plain'], "# comment\r\n".str_repeat("$entry\r\n", 10));
    }

    #[Test]
    public function the_four_lists_are_replaced_together_and_matched_locally()
    {
        $this->setting(SfsMode::SETTING, 'offline');
        $http = $this->fakeDownloads(
            $this->list("192.0.2.0/24\n2001:db8::/32"),
            $this->list('Exact.test'),
            $this->list('Bulk-Mail'),
            $this->list("Spammer\nFÖÖ"),
            $this->list('203.0.113.0/24'),
            new Response(200, ['Content-Type' => 'text/html'], '<html>Error</html>'),
            $this->list('192.0.2.0/33'),
            $this->list('0.0.0.0/0'),
        );

        $container = $this->app()->getContainer();
        $lookup = $container->make(LocalSfsLookup::class);
        $store = $container->make(BlocklistStore::class);

        $path = $this->tmpDir().'/storage/fof-anti-spam/blocklists.json';

        try {
            $this->assertStringContainsString('updated', $this->runCommand(['command' => self::COMMAND]));
            $this->assertSame(filemtime($path), $store->updatedAt()?->getTimestamp());
            $this->assertSame('GET', $http->getLastRequest()->getMethod());
            $this->assertSame('https://www.stopforumspam.com/downloads/toxic_usernames_partial.txt', (string) $http->getLastRequest()->getUri());

            $result = $lookup->check('192.0.2.1', 'a@EXACT.test', 'aSpamMer123');
            $this->assertTrue($result->ip->blacklisted);
            $this->assertTrue($result->email->blacklisted);
            $this->assertTrue($result->username->blacklisted);
            $this->assertTrue($lookup->check('2001:db8::1', null, null)->ip->blacklisted);
            $this->assertTrue($lookup->check(null, 'a@site.BULK-mail.test', null)->email->blacklisted);
            $this->assertTrue($lookup->check(null, null, 'prefixFöö')->username->blacklisted);
            $this->assertTrue($lookup->check(null, '"a@b"@exact.test', null)->email->blacklisted);
            $this->assertNull($lookup->check(null, 'exact.test', null)->email);
            $this->assertNull($lookup->check(null, 'bulk-mail@sub.exact.test', null)->email);

            $original = $store->read();
            foreach (['Unexpected response', 'Invalid entry', 'Invalid entry'] as $error) {
                $this->assertStringContainsString($error, $this->runCommand(['command' => self::COMMAND]));
                $this->assertSame($original, $store->read());
            }

            foreach ([[], ['valid', ''], ['valid', null], ['key' => 'value']] as $invalid) {
                file_put_contents($path, json_encode(['domains' => $invalid] + $original, JSON_THROW_ON_ERROR));
                $this->assertNull($store->read());
            }

            file_put_contents($path, '{');
            $this->assertNull($store->updatedAt());
            $this->assertFalse($lookup->check('192.0.2.1', null, null)->success);
        } finally {
            if (is_file($path)) {
                unlink($path);
            }
        }
    }
}

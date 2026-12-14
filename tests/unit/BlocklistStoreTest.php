<?php

/*
 * This file is part of fof/anti-spam.
 *
 * Copyright (c) FriendsOfFlarum.
 *
 * For the full copyright and license information, please view the LICENSE.md
 * file that was distributed with this source code.
 */

namespace FoF\AntiSpam\Tests\unit;

use Flarum\Foundation\Paths;
use FoF\AntiSpam\Blocklist\BlocklistStore;
use FoF\AntiSpam\Blocklist\LocalSfsLookup;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Filesystem\Filesystem;

class BlocklistStoreTest extends TestCase
{
    private const LISTS = [
        'networks' => ['192.0.2.0/24'],
        'domains' => ['exact.test', 'exact.test'],
        'partialDomains' => ['bulk-mail'],
        'usernames' => ["it's literal", 'back\\slash', '$username'],
    ];

    private string $storage;
    private string $directory;
    private BlocklistStore $store;

    protected function setUp(): void
    {
        $this->storage = sys_get_temp_dir().'/fof-anti-spam-'.bin2hex(random_bytes(8));
        $this->directory = $this->storage.'/fof-anti-spam';
        $paths = new Paths(['base' => __DIR__, 'public' => __DIR__, 'storage' => $this->storage]);
        $this->store = new BlocklistStore($paths, new Filesystem());
    }

    protected function tearDown(): void
    {
        (new Filesystem())->remove($this->storage);
    }

    #[Test]
    public function compiled_lists_preserve_literal_strings_and_index_exact_domains()
    {
        $this->store->replace(self::LISTS);

        $expected = self::LISTS;
        $expected['domains'] = ['exact.test' => true];
        $this->assertSame($expected, $this->store->read());
    }

    #[Test]
    public function readers_switch_revisions_and_only_the_previous_one_is_kept()
    {
        $this->store->replace(self::LISTS);
        $first = glob($this->directory.'/*.php')[0];
        $this->assertSame(['exact.test' => true], $this->store->read()['domains']);

        $this->store->replace(self::LISTS);
        $this->assertSame([$first], glob($this->directory.'/*.php'));

        $this->store->replace(['domains' => ['next.test']] + self::LISTS);
        $this->assertSame(['next.test' => true], $this->store->read()['domains']);
        $this->assertFileExists($first);

        $this->store->replace(['domains' => ['latest.test']] + self::LISTS);
        $this->assertSame(['latest.test' => true], $this->store->read()['domains']);
        $this->assertFileDoesNotExist($first);
        $this->assertCount(2, glob($this->directory.'/*.php'));
    }

    #[Test]
    public function the_admin_timestamp_tracks_refreshes_without_loading_the_lists()
    {
        $this->assertNull($this->store->updatedAt());
        $this->store->replace(self::LISTS);
        $path = glob($this->directory.'/*.php')[0];
        $yesterday = time() - 86400;
        touch($this->directory.'/blocklists.current', $yesterday);

        $this->assertSame($yesterday, $this->store->updatedAt()?->getTimestamp());
        $this->store->replace(self::LISTS);
        $this->assertGreaterThan($yesterday, $this->store->updatedAt()?->getTimestamp());
        $this->assertNotContains(realpath($path), get_included_files());

        unlink($path);
        $this->assertNull($this->store->updatedAt());
    }

    #[Test]
    public function missing_or_damaged_files_leave_the_check_unavailable()
    {
        $lookup = new LocalSfsLookup($this->store);
        $this->assertNull($this->store->read());

        $this->store->replace(self::LISTS);
        $path = glob($this->directory.'/*.php')[0];
        file_put_contents($path, str_repeat('x', filesize($path)));
        $this->assertNull($this->store->read());

        file_put_contents($path, '<?php');
        $this->assertNull($this->store->updatedAt());
        $this->assertFalse($lookup->check('192.0.2.1', null, null)->success);

        $this->store->replace(self::LISTS);
        $this->assertTrue($lookup->check('192.0.2.1', null, null)->success);
        file_put_contents($this->directory.'/blocklists.current', '../invalid');
        $this->assertNull($this->store->read());
    }
}

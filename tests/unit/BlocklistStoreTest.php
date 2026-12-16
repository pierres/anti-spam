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
    private string $path;
    private BlocklistStore $store;

    protected function setUp(): void
    {
        $this->storage = sys_get_temp_dir().'/fof-anti-spam-'.bin2hex(random_bytes(8));
        $this->path = $this->storage.'/fof-anti-spam/blocklists.php';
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
    public function a_reader_sees_replacements_even_with_the_same_size_and_timestamp()
    {
        $this->store->replace(self::LISTS);
        $timestamp = time() - 60;
        touch($this->path, $timestamp);
        $this->assertSame(['exact.test' => true], $this->store->read()['domains']);

        $this->store->replace(['domains' => ['other.test']] + self::LISTS);
        touch($this->path, $timestamp);

        // A worker with the old file cached may use it once while invalidating it.
        $this->assertContains($this->store->read()['domains'], [['exact.test' => true], ['other.test' => true]]);
        $this->assertSame(['other.test' => true], $this->store->read()['domains']);
        $this->assertSame([$this->path], glob(dirname($this->path).'/*'));
    }

    #[Test]
    public function the_admin_timestamp_tracks_refreshes_without_loading_the_lists()
    {
        $this->assertNull($this->store->updatedAt());
        $this->store->replace(self::LISTS);
        $yesterday = time() - 86400;
        touch($this->path, $yesterday);

        $this->assertSame($yesterday, $this->store->updatedAt()?->getTimestamp());
        $this->store->replace(self::LISTS);
        $this->assertGreaterThan($yesterday, $this->store->updatedAt()?->getTimestamp());
        $this->assertNotContains(realpath($this->path), get_included_files());

        unlink($this->path);
        $this->assertNull($this->store->updatedAt());
    }

    #[Test]
    public function missing_or_damaged_files_leave_the_check_unavailable()
    {
        $lookup = new LocalSfsLookup($this->store);
        $this->assertNull($this->store->read());

        $this->store->replace(self::LISTS);
        $contents = file_get_contents($this->path);
        file_put_contents($this->path, str_replace('exact.test', 'other.test', $contents));
        $this->assertNull($this->store->read());

        file_put_contents($this->path, str_repeat('x', filesize($this->path)));
        $this->assertNull($this->store->read());

        file_put_contents($this->path, '<?php');
        $this->assertNull($this->store->updatedAt());
        $this->assertFalse($lookup->check('192.0.2.1', null, null)->success);

        $this->store->replace(self::LISTS);
        $this->assertTrue($lookup->check('192.0.2.1', null, null)->success);
        unlink($this->path);
        $this->assertNull($this->store->read());
    }
}

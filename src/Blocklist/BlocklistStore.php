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

use Carbon\Carbon;
use Flarum\Foundation\Paths;
use Symfony\Component\Filesystem\Filesystem;

class BlocklistStore
{
    private const HEADER = "<?php return ['%64s', // %d bytes\n";

    private string $path;

    public function __construct(Paths $paths, private Filesystem $files)
    {
        $this->path = $paths->storage.'/fof-anti-spam/blocklists.php';
    }

    /** @param array{networks: list<string>, domains: list<string>, partialDomains: list<string>, usernames: list<string>} $lists */
    public function replace(array $lists): void
    {
        $lists['domains'] = array_fill_keys($lists['domains'], true);
        $body = var_export($lists, true)."];\n";
        $header = sprintf(self::HEADER, hash('sha256', $body), strlen($body));

        $this->files->dumpFile($this->path, $header.$body);
    }

    public function updatedAt(): ?Carbon
    {
        if ($this->revision() === null) {
            return null;
        }

        $timestamp = @filemtime($this->path);

        return $timestamp === false ? null : Carbon::createFromTimestampUTC($timestamp);
    }

    /** @return array{networks: list<string>, domains: array<string, true>, partialDomains: list<string>, usernames: list<string>}|null */
    public function read(): ?array
    {
        $cached = function_exists('opcache_is_script_cached') && @opcache_is_script_cached($this->path);
        $revision = $this->revision(verify: ! $cached);
        if ($revision === null) {
            return null;
        }

        try {
            $data = @include $this->path;
        } catch (\ParseError) {
            return null;
        }

        // A CLI refresh cannot clear the web pool's OPcache. Use the previous lists
        // for this registration and let the next request compile the new ones.
        if (($data[0] ?? null) !== $revision && function_exists('opcache_invalidate')) {
            @opcache_invalidate($this->path, true);
        }

        $lists = $data[1] ?? null;
        foreach (['networks', 'domains', 'partialDomains', 'usernames'] as $name) {
            if (! is_array($lists[$name] ?? null) || $lists[$name] === []) {
                return null;
            }
        }

        return $lists;
    }

    // Only the first line is needed for the admin timestamp and warm OPcache hits.
    private function revision(bool $verify = false): ?string
    {
        $file = @fopen($this->path, 'rb');
        if (! $file) {
            return null;
        }

        $header = fgets($file, 128);
        if (! $header || sscanf($header, self::HEADER, $revision, $size) !== 2) {
            return null;
        }

        if ((fstat($file)['size'] ?? null) !== strlen($header) + $size) {
            return null;
        }

        if ($verify) {
            $hash = hash_init('sha256');
            hash_update_stream($hash, $file);
            if (hash_final($hash) !== $revision) {
                return null;
            }
        }

        return $revision;
    }
}

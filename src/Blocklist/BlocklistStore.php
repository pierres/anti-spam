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
    private string $directory;
    private string $current;

    public function __construct(Paths $paths, private Filesystem $files)
    {
        $this->directory = $paths->storage.'/fof-anti-spam';
        $this->current = $this->directory.'/blocklists.current';
    }

    /** @param array{networks: list<string>, domains: list<string>, partialDomains: list<string>, usernames: list<string>} $lists */
    public function replace(array $lists): void
    {
        $lists['domains'] = array_fill_keys($lists['domains'], true);
        $php = "<?php\n\nreturn ".var_export($lists, true).";\n";

        // A new filename keeps OPcache correct even when timestamp checks are disabled.
        $revision = hash('sha256', $php);
        $path = $this->path($revision);
        $previous = $this->activeRevision();
        $old = glob($this->directory.'/blocklists.*.php') ?: [];

        // Publish all four lists together. Only the small pointer changes on an identical refresh.
        if (! is_file($path) || hash_file('sha256', $path) !== $revision) {
            $this->files->dumpFile($path, $php);
        }

        $this->files->dumpFile($this->current, $revision.':'.strlen($php));

        // A registration may still be about to include the previous revision.
        foreach ($old as $file) {
            if (! preg_match('/^blocklists\.([a-f0-9]{64})\.php$/D', basename($file), $matches)) {
                continue;
            }

            if (! in_array($matches[1], [$revision, $previous], true)) {
                @unlink($file);
            }
        }
    }

    public function updatedAt(): ?Carbon
    {
        if ($this->activeRevision() === null) {
            return null;
        }

        $timestamp = @filemtime($this->current);

        return $timestamp === false ? null : Carbon::createFromTimestampUTC($timestamp);
    }

    /** @return array{networks: list<string>, domains: array<string, true>, partialDomains: list<string>, usernames: list<string>}|null */
    public function read(): ?array
    {
        $revision = $this->activeRevision();
        if ($revision === null) {
            return null;
        }

        // Check the generated file before compiling it, without rereading a warm OPcache entry.
        $path = $this->path($revision);
        $cached = function_exists('opcache_is_script_cached') && @opcache_is_script_cached($path);
        if (! $cached && @hash_file('sha256', $path) !== $revision) {
            return null;
        }

        try {
            $lists = @include $path;
        } catch (\ParseError) {
            return null;
        }

        foreach (['networks', 'domains', 'partialDomains', 'usernames'] as $name) {
            if (! is_array($lists[$name] ?? null) || $lists[$name] === []) {
                return null;
            }
        }

        return $lists;
    }

    private function activeRevision(): ?string
    {
        $pointer = @file_get_contents($this->current);
        if (! $pointer || ! preg_match('/^([a-f0-9]{64}):([0-9]+)$/D', $pointer, $matches)) {
            return null;
        }

        [, $revision, $size] = $matches;
        $path = $this->path($revision);

        return is_readable($path) && @filesize($path) === (int) $size ? $revision : null;
    }

    private function path(string $revision): string
    {
        return $this->directory.'/blocklists.'.$revision.'.php';
    }
}

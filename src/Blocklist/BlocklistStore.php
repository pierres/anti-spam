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
use Illuminate\Support\Arr;
use Symfony\Component\Filesystem\Exception\IOExceptionInterface;
use Symfony\Component\Filesystem\Filesystem;

/**
 * @phpstan-type Lists array{networks: list<string>, domains: list<string>, partialDomains: list<string>, usernames: list<string>}
 */
class BlocklistStore
{
    private string $path;

    public function __construct(Paths $paths, private Filesystem $files)
    {
        $this->path = $paths->storage.'/fof-anti-spam/blocklists.json';
    }

    /** @param Lists $lists */
    public function replace(array $lists): void
    {
        // Publish all four lists together, only after every download has succeeded.
        $this->files->dumpFile($this->path, json_encode($lists, JSON_THROW_ON_ERROR));
    }

    public function updatedAt(): ?Carbon
    {
        if (! is_file($this->path) || $this->read() === null) {
            return null;
        }

        $timestamp = filemtime($this->path);

        return $timestamp === false ? null : Carbon::createFromTimestampUTC($timestamp);
    }

    /** @return Lists|null */
    public function read(): ?array
    {
        try {
            $lists = json_decode($this->files->readFile($this->path), true, 3, JSON_THROW_ON_ERROR);
        } catch (IOExceptionInterface|\JsonException) {
            return null;
        }

        foreach (['networks', 'domains', 'partialDomains', 'usernames'] as $name) {
            $entries = $lists[$name] ?? null;
            if (! is_array($entries) || ! Arr::isList($entries) || $entries === []) {
                return null;
            }

            if (! Arr::every($entries, fn ($entry) => is_string($entry) && $entry !== '')) {
                return null;
            }
        }

        return $lists;
    }
}

"""PHP CLI inside the release image, with only application code and explicit fixture mounts."""
from pathlib import Path


def php_in_image(image, source, mounts=()):
    command = ['docker', 'run', '--pull', 'never', '--rm', '--network', 'none', '--pids-limit', '64',
               '--memory', '160m', '--entrypoint', 'php', '--mount',
               f'type=bind,src={Path(source).resolve() / "app"},dst=/src/app,readonly']
    if (Path(source) / 'app/config.php').exists():
        command += ['--mount', 'type=bind,src=/dev/null,dst=/src/app/config.php,readonly']
    for mount in mounts:
        command += ['--mount', mount]
    return command + [image]

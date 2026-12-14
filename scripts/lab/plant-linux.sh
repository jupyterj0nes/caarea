#!/bin/sh
# Plants what the December checks need on a Linux lab host: histories of interpreters and
# of less, and a bzip2 copy of a log. Undone by `plant-linux.sh undo`. Lab only.
if [ "$1" = undo ]; then
  rm -f "$HOME/.python_history" "$HOME/.mysql_history" "$HOME/.lesshst"
  sudo rm -f /var/log/auth.log.9.bz2
  echo undone; exit 0
fi
printf 'import os\nos.system("id; echo rfmarker-python")\n' > "$HOME/.python_history"
printf '_HiStOrY_V2_\nselect\\040user,host\\040from\\040mysql.user\\040--\\040rfmarker-mysql;\n' > "$HOME/.mysql_history"
printf '.less-history-file:\n.search\n"rfmarker-search\n.shell\n"id; echo rfmarker-less\n' > "$HOME/.lesshst"
sudo sh -c 'cp /var/log/auth.log /var/log/auth.log.9 && bzip2 -f /var/log/auth.log.9'
ls -la "$HOME/.python_history" "$HOME/.mysql_history" "$HOME/.lesshst" /var/log/auth.log.9.bz2
echo planted

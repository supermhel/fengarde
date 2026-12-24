- Console, Sources view (English and German): it no longer says that RFC 5424 syslog is not parsed. It now says
  that the header is read and that no real sender has been run against it.
- `ruggedcom_ros` reads ROS messages behind an RFC 5424 header with a nil APP-NAME, as a relay would re-frame
  them; before, they stayed generic events and no logon rule saw them. The ROS documents describe RFC 3164 only.
  Proven by `parsers/test_ruggedcom_ros.py` and `test_ruggedcom_ros_e2e.py` with synthetic lines, with no device
  and no relay.

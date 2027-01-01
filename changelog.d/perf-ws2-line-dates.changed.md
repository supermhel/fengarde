- WS-2 reads the date of a text line more cheaply: a date text is read once and remembered (1,024 texts of at most 64
  characters), and the year of a date without one is worked out for every line with integer arithmetic instead of three
  `datetime` objects. Every date is read as before; `TestSameAsBefore` compares the new rule with the old one.

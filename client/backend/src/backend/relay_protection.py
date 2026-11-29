import threading

class ReplayWindow:
    """
    Proteção anti-replay com janela deslizante.

    Retorna True quando a sequência é aceita.
    Retorna False quando é duplicada ou antiga.
    """

    def __init__(self, size=64, highest=-1, bitmap=0):
        if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
            raise ValueError("O tamanho da janela deve ser positivo")

        self.size = size
        self.mask = (1 << size) - 1
        self.restore(highest, bitmap)
        self.lock = threading.Lock()

    def restore(self, highest, bitmap):
        if (
            not isinstance(highest, int)
            or isinstance(highest, bool)
            or highest < -1
            or not isinstance(bitmap, int)
            or isinstance(bitmap, bool)
            or bitmap < 0
            or bitmap & ~self.mask
            or (highest == -1 and bitmap != 0)
            or (highest >= 0 and not bitmap & 1)
        ):
            raise ValueError("Estado inválido da janela anti-replay")

        self.highest = highest
        self.bitmap = bitmap

    def accept(self, sequence):
        if not isinstance(sequence, int) or isinstance(sequence, bool):
            return False

        if sequence < 0:
            return False

        with self.lock:
            # Primeira mensagem
            if self.highest == -1:
                self.highest = sequence
                self.bitmap = 1
                return True

            # Mensagem mais recente: avança a janela
            if sequence > self.highest:
                shift = sequence - self.highest

                if shift >= self.size:
                    self.bitmap = 1
                else:
                    self.bitmap = (
                        (self.bitmap << shift) | 1
                    ) & self.mask

                self.highest = sequence
                return True

            # Mensagem anterior ao maior número recebido
            distance = self.highest - sequence

            # Fora da janela
            if distance >= self.size:
                return False

            bit = 1 << distance

            # Já foi recebida
            if self.bitmap & bit:
                return False

            # Ainda não foi recebida: marca como recebida
            self.bitmap |= bit
            return True

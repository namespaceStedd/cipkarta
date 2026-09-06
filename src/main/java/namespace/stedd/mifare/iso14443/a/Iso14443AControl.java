package namespace.stedd.mifare.iso14443.a;

import namespace.stedd.mifare.CmdSystem;
import namespace.stedd.mifare.MifareCmd;
import namespace.stedd.mifare.MifareReader;
import namespace.stedd.mifare.type.EmFieldMode;
import namespace.stedd.data.type.ExoByte;

import static namespace.stedd.mifare.iso14443.a.Iso14443ACommand.*;

/**
 * Управление картами типа A стандарта ISO 14443.
 * @author Namespace Stedd
 */
public class Iso14443AControl extends CmdSystem {

    /**
     * Создание центра управления картами типа A стандарта ISO 14443.
     * @author Namespace Stedd
     * @param reader считыватель Mifare
     */
    public Iso14443AControl(MifareReader reader) {
        super(reader);
    }

    /**
     * Перевод активной карты типа A в состояние Halt.
     * @author Namespace Stedd
     * @return успех перевода
     */
    public boolean haltA() {
        return this.applied(HaltA);
    }

    /**
     * Активировать режим T=CL:
     * получение доступных скоростей и установка скорости работы с картой.
     * @author Namespace Stedd
     * @param cid логический идентификатор карты для обмена по протоколу T=CL –
     *            любое число в диапазоне 0..14 (см. ISO 14443-3 7.10.6)
     * @param receivingSpeed устанавливаемая скорость приёма в режимах ISO 14443
     *                       (поток данных от карты к считывателю)
     * @param sendingSpeed устанавливаемая скорость передачи в режимах ISO 14443
     *                     (поток данных от считывателя к карте)
     * @return структура Answer To Select (см. ISO 14443-4 5.1, 5.2)
     */
    public byte[] iso14443A4Activate(byte cid, short receivingSpeed, short sendingSpeed) {
        byte baudrate = EmFieldMode.ISO14443A.toSpeedingBits(receivingSpeed, sendingSpeed);
        return this.getDynamicDataOnly(ISO14443A4Activate, cid, baudrate);
    }

    /**
     * Вход в режим T=CL и чтение информации ATS из карты.
     * @author Namespace Stedd
     * @param cid логический идентификатор карты для обмена по протоколу T=CL –
     *            любое число в диапазоне 0..14 (см. ISO 14443-3 7.10.6)
     * @return структура Answer To Select (см. ISO 14443-4 5.1, 5.2)
     */
    public byte[] iso14443A4Rats(byte cid) {
        return this.getDynamicDataOnly(ISO14443A4RATS, cid);
    }

    /**
     * Установка протокола и параметров работы с картой по протоколу T=CL.
     * @param cid логический идентификатор карты для обмена по протоколу T=CL –
     *            любое число в диапазоне 0..14 (см. ISO 14443-3 7.10.6)
     * @param receivingSpeed устанавливаемая скорость приёма в режимах ISO 14443
     *                       (поток данных от карты к считывателю)
     * @param sendingSpeed устанавливаемая скорость передачи в режимах ISO 14443
     *                     (поток данных от считывателя к карте)
     * @return успешность установки протокола
     */
    public boolean iso14443A4PPS(byte cid, short receivingSpeed, short sendingSpeed) {
        byte baudrate = EmFieldMode.ISO14443A.toSpeedingBits(receivingSpeed, sendingSpeed);
        return this.applied(ISO14443A4PPS, cid, baudrate);
    }

    /**
     * Активация карты типа A, находящейся в состоянии Idle.
     * @author Namespace Stedd
     * @return данные, полученные с карты
     */
    public byte[] activateIdleA() {
        return this.activateIdleA(false);
    }

    /**
     * Активация карты типа A, находящейся в состоянии Idle.
     * @author Namespace Stedd
     * @param uidOnly необходимость предоставления только уникальный номер карты
     * @return данные, полученные с карты
     */
    public byte[] activateIdleA(boolean uidOnly) {
        MifareCmd cmd = ActivateIdleA;
        return uidOnly ?
                this.getDynamicDataOnly(cmd) :
                this.getData(cmd);
    }

    /**
     * Активация карты типа A, находящейся в состоянии Halt.
     * @author Namespace Stedd
     * @param uid уникальный номер карты
     * @return данные активации: [0-1] – ATQ, [2] – SAK.
     */
    public byte[] activateWakeupA(byte[] uid) {
        return this.getData(
                ActivateWakeupA,
                ExoByte.mergeByteArrays(
                        // TODO: [0] – only byte
                        new byte[] { (byte) uid.length },
                        uid
                )
        );
    }

}
